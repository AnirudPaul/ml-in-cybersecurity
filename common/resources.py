"""Keeping the pipeline inside the RAM this machine actually has.

The APK feature extractors used to open a plain ``ProcessPoolExecutor()``. With no
worker limit Python starts **one worker per CPU core** - 24 on this machine - and
every one of those workers decrypts a family archive, holds the APK bytes in
memory, and (in the deep extractor) builds a full Androguard call graph. A single
worker peaks at roughly half a gigabyte; twenty-four of them want more than the
box has, so the run climbed to 100% memory and the kernel killed it.

Nothing here makes the analysis different. It only decides *how many* pieces of it
run at the same time, based on memory that is genuinely free right now rather than
on the core count, which tells you nothing about RAM.

Three things keep the ceiling down:

  * **Size the pool by memory, not by cores.** Each extractor declares how much a
    single worker costs and gets the number of workers that fits in the budget.
  * **Only submit a few jobs ahead.** Submitting all 317 archives at once queues
    317 result payloads in the parent process. We keep a small number in flight
    and pull each result out as it lands.
  * **Recycle workers.** Androguard leaks a little on some malformed samples, so
    a worker that has done a fixed number of archives is replaced by a fresh one.

Import ``cap_thread_pools()`` before NumPy does any heavy lifting: each worker
would otherwise start its own BLAS thread pool, multiplying threads by workers.
"""
from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from typing import Any

# Leave this share of free memory untouched, for the parent process, the page
# cache and whatever else the user is running. Filling RAM to the brim is what
# triggers the killer in the first place.
HEADROOM = 0.35

# Even with memory to spare, more workers than cores just adds contention.
MAX_WORKERS = os.cpu_count() or 4

# Replace a worker after this many archives so slow leaks cannot accumulate.
TASKS_PER_CHILD = 8


def available_mb() -> int:
    """Memory we can actually take right now, in MB.

    ``MemAvailable`` is the kernel's own estimate of what a new process can get
    without swapping - unlike ``MemFree`` it counts page cache that would be
    dropped under pressure, so it is the honest number to budget against.
    """
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 4096  # a conservative guess if /proc is not readable


def worker_count(mb_per_worker: int, hard_cap: int | None = None) -> int:
    """How many workers of this size fit in the memory budget."""
    budget = available_mb() * (1.0 - HEADROOM)
    fits = int(budget // max(mb_per_worker, 1))
    n = max(1, min(fits, MAX_WORKERS, hard_cap or MAX_WORKERS))
    print(f"memory budget: {available_mb():,} MB available, "
          f"~{mb_per_worker} MB per worker -> {n} worker(s)")
    return n


def cap_thread_pools(threads: int = 1) -> None:
    """Stop every worker from starting its own BLAS/OpenMP thread pool.

    NumPy, scikit-learn and PyTorch each spin up threads per core on import. In a
    24-worker pool that is hundreds of threads, all with their own scratch
    buffers, competing for the same cores. One thread per worker is what we want
    when the parallelism already comes from processes.
    """
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS",
                "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
        os.environ.setdefault(var, str(threads))


def bounded_map(
    fn: Callable[..., Any],
    jobs: Iterable[Any],
    workers: int,
    inflight: int | None = None,
    timeout: int = 900,
) -> Iterator[Any]:
    """Run ``fn`` over ``jobs`` in parallel, keeping only a few jobs in flight.

    Yields each result as it finishes, in completion order. A job that raises or
    outruns ``timeout`` is skipped with a warning rather than killing the run -
    across a corpus of a few hundred archives, a couple of broken ones are
    expected and losing the whole pass over them would be worse.
    """
    jobs = list(jobs)
    # Two jobs queued per worker: enough that nobody sits idle waiting for the
    # parent, small enough that finished results cannot pile up unread.
    inflight = inflight or max(workers * 2, 2)

    pending: set = set()
    it = iter(jobs)
    done_count = 0

    with ProcessPoolExecutor(max_workers=workers,
                             max_tasks_per_child=TASKS_PER_CHILD) as pool:
        # Prime the queue.
        for job in it:
            pending.add(pool.submit(fn, job))
            if len(pending) >= inflight:
                break

        while pending:
            finished, pending = wait(pending, return_when=FIRST_COMPLETED)
            for fut in finished:
                done_count += 1
                try:
                    yield fut.result(timeout=timeout)
                except Exception as exc:
                    print(f"  ! job failed, skipping: {type(exc).__name__}: {exc}")
                # Top the queue back up, one new job per finished job.
                for job in it:
                    pending.add(pool.submit(fn, job))
                    break
