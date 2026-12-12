"""Common CPU envelope for both local actors and the workload driver."""

import os


def trial_cpu_sets(permitted):
    allowed = tuple(sorted(set(permitted)))
    if not allowed:
        raise ValueError("the trial requires at least one permitted CPU")
    actors = allowed[:4]
    driver = allowed[4:6] if len(allowed) >= 6 else actors
    return actors, driver


def bind_trial_cpus():
    allowed = tuple(sorted(os.sched_getaffinity(0)))
    actors, driver = trial_cpu_sets(allowed)
    os.sched_setaffinity(0, driver)
    actual = tuple(sorted(os.sched_getaffinity(0)))
    if actual != driver:
        raise RuntimeError(f"workload driver CPU affinity differs from the trial plan: {actual}")
    return allowed, actors, actual


def actor_command(command, cpus):
    if cpus is None:
        return command
    cpulist = ",".join(str(cpu) for cpu in cpus)
    return ["taskset", "--cpu-list", cpulist, *command]
