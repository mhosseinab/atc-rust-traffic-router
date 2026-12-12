import unittest

from distributions import diversity, frequencies


class DistributionChecks(unittest.TestCase):
    def test_support_catches_outlier_and_swapped_weights(self):
        support = {"cache-a", "cache-b"}
        java = [["cache-a"] * 100 + ["cache-b"] * 900] * 3
        self.assertEqual(frequencies(java, java, support)["verdict"], "PASS")
        swapped = [["cache-b"] * 100 + ["cache-a"] * 900] * 3
        self.assertEqual(frequencies(java, swapped, support)["verdict"], "FAIL")
        outlier = [*java[:-1], ["cache-c", *java[-1]]]
        self.assertEqual(frequencies(java, outlier, support)["out_of_support"], ["cache-c"])
        self.assertEqual(frequencies(java, java, support | {"rare"})["verdict"], "INCONCLUSIVE")

    def test_diversity_catches_premature_repeat(self):
        support = {"cache-a", "cache-b", "cache-c"}
        diversity(["cache-b", "cache-a", "cache-c", "cache-a", "cache-b"], support, 3)
        with self.assertRaises(ValueError):
            diversity(["cache-b", "cache-a", "cache-a", "cache-c", "cache-b"], support, 3)


if __name__ == "__main__":
    unittest.main()
