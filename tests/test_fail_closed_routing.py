import unittest

from aop_harness.evidence import EscalationDispatch


class NoResponsePolicy:
    def rule_on(self, bundle):
        return {"outcome": "timeout", "note": "no response"}


class FailClosedRoutingTests(unittest.TestCase):
    def setUp(self):
        self.bundle = {"case_id": "RAN-TEST-001"}

    def test_missing_route_does_not_invent_on_call_recipient(self):
        dispatch = EscalationDispatch([])
        self.assertIsNone(dispatch.route_for("approval-required"))

    def test_non_response_without_configured_fallback_stays_unresolved(self):
        dispatch = EscalationDispatch([])
        record = dispatch.dispatch(self.bundle, None, NoResponsePolicy())
        self.assertFalse(record["routed_to_fallback"])
        self.assertTrue(record["unresolved"])
        self.assertEqual(record["ruling"]["outcome"], "defer")
        self.assertIsNone(record["ruling"]["approver"])
        self.assertNotIn("on-call", str(record).lower())

    def test_explicit_fallback_is_preserved(self):
        dispatch = EscalationDispatch([])
        record = dispatch.dispatch(self.bundle, "ran-operations-engineer",
                                   NoResponsePolicy(), fallback_role="duty-supervisor")
        self.assertTrue(record["routed_to_fallback"])
        self.assertEqual(record["ruling"]["approver"], "fallback:duty-supervisor")
        self.assertEqual(record["ruling"]["outcome"], "defer")


if __name__ == "__main__":
    unittest.main()
