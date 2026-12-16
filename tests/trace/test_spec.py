"""Cross-check the order test against brute-force assignments of linearization points."""

from itertools import permutations, product
from unittest import TestCase

from spec import Violation, check_intervals


class Intervals(TestCase):
    def test_all_three_writer_interleavings(self):
        for events in permutations(range(6)):
            spans = [(events.index(i), events.index(i + 3)) for i in range(3)]
            if any(start > end for start, end in spans):
                continue
            calls = [
                dict(operation=i, start=start, end=end, result="ok") for i, (start, end) in enumerate(spans)
            ]
            # Independent oracle: choose a time within each call, breaking ties in log order.
            points = [range(start, end + 1) for start, end in spans]
            for order in permutations(range(3)):
                possible = any(t[order[0]] <= t[order[1]] <= t[order[2]] for t in product(*points))
                try:
                    check_intervals(calls, order)
                    accepted = True
                except Violation:
                    accepted = False
                self.assertEqual(accepted, possible, (spans, order))

    def test_lost_ack_is_not_rejection(self):
        call = dict(operation="update", start=0, end=1, result="unknown")
        check_intervals([call], [])
        check_intervals([call], ["update"])
        for result, observed in [("ok", []), ("rejected", ["update"]), ("unknown", ["update", "update"])]:
            with self.assertRaises(Violation):
                check_intervals([dict(call, result=result)], observed)
