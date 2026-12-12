"""Conservative repeat-calibrated paired score for synthetic stochastic cases."""

from collections import Counter
import math


def frequencies(java, rust, expected_support, *, family_alpha=0.01):
    """Call for one DS on disjoint runs from each engine.

    Unknown destinations always fail. Missing permitted destinations remain
    inconclusive when the Java reference did not establish their mass.
    """
    if len(java) < 3 or len(rust) < 3 or not 0 < family_alpha < 1:
        raise ValueError("use at least three repeats per engine and a valid family alpha")
    if not expected_support:
        raise ValueError("there must be at least one configured destination")
    groups = [Counter(run) for run in (*java, *rust)]
    if not all(groups):
        raise ValueError("every repeat must validate at least one observation")
    reference_groups, candidate_groups = groups[:len(java)], groups[len(java):]
    reference = sum(reference_groups, Counter())
    candidate = sum(candidate_groups, Counter())
    unknown = sorted((reference.keys() | candidate.keys()) - expected_support)
    size_java, size_rust = reference.total(), candidate.total()
    # Concentration bound for the difference between independent means of
    # Bernoulli observations, with Bonferroni correction across outcomes.
    alpha_each = family_alpha / len(expected_support)
    noise = math.sqrt((1 / size_java + 1 / size_rust) * math.log(2 / alpha_each) / 2)
    bins = {}
    failed = bool(unknown)
    inconclusive = False
    for target in sorted(expected_support):
        rates_java = [sample[target] / sample.total() for sample in reference_groups]
        repeat_drift = max(rates_java) - min(rates_java)
        rate_java = reference[target] / size_java
        rate_rust = candidate[target] / size_rust
        tolerance = repeat_drift + noise
        difference = abs(rate_rust - rate_java)
        if difference > tolerance:
            verdict = "FAIL"
            failed = True
        elif not reference[target] or not candidate[target]:
            verdict = "INCONCLUSIVE"
            inconclusive = True
        else:
            verdict = "PASS"
        bins[target] = {
            "java_count": reference[target], "rust_count": candidate[target],
            "java_rate": rate_java, "rust_rate": rate_rust,
            "java_repeat_drift": repeat_drift, "tolerance": tolerance,
            "absolute_difference": difference, "verdict": verdict,
        }
    return {
        "verdict": "FAIL" if failed else "INCONCLUSIVE" if inconclusive else "PASS",
        "out_of_support": unknown,
        "sample_size": {"java": size_java, "rust": size_rust},
        "family_alpha": family_alpha,
        "outcomes": bins,
    }


def diversity(trace, eligible_cache_ids, unique_until):
    """Reject premature reuse even if the candidates and response size match."""
    if any(cache not in eligible_cache_ids for cache in trace):
        raise ValueError("client-steering response left the configured cache support")
    if len(trace) < unique_until or len(set(trace[:unique_until])) != unique_until:
        raise ValueError("client-steering response repeated a cache before exhausting eligible choices")
