import unittest

from risk_engine import calculate_risk
from adaptive_auth import authentication_decision


class TestAdaptiveAuthentication(unittest.TestCase):

    def test_normal_login(self):
        risk = calculate_risk()
        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "LOW")

    def test_unknown_device(self):
        risk = calculate_risk(unknown_device=True)
        self.assertEqual(risk["score"], 30)
        self.assertTrue(risk["require_mfa"])

    def test_changed_ip(self):
        risk = calculate_risk(changed_ip=True)
        self.assertEqual(risk["score"], 25)

    def test_failed_attempts(self):
        risk = calculate_risk(failed_attempts=3)
        self.assertEqual(risk["score"], 35)
        self.assertTrue(risk["require_mfa"])

    def test_unusual_time(self):
        risk = calculate_risk(unusual_time=True)
        self.assertEqual(risk["score"], 10)

    def test_high_risk(self):
        risk = calculate_risk(
            unknown_device=True,
            changed_ip=True,
            failed_attempts=3,
            unusual_time=True
        )
        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["level"], "HIGH")

    def test_password_only(self):
        decision = authentication_decision(
            "password_only", {}
        )
        self.assertEqual(decision, "ALLOW")

    def test_mandatory_mfa(self):
        decision = authentication_decision(
            "mandatory_mfa", {}, True, True
        )
        self.assertEqual(decision, "MFA_REQUIRED")

    def test_adaptive_low_risk(self):
        risk = calculate_risk()
        risk["first_login"] = False

        decision = authentication_decision(
            "adaptive_mfa", risk, True, True
        )
        self.assertEqual(decision, "ALLOW")

    def test_adaptive_high_risk(self):
        risk = calculate_risk(
            unknown_device=True,
            failed_attempts=3
        )
        risk["first_login"] = False

        decision = authentication_decision(
            "adaptive_mfa", risk, True, True
        )
        self.assertEqual(decision, "MFA_REQUIRED")

    def test_untrusted_device(self):
        risk = calculate_risk()
        risk["first_login"] = False

        decision = authentication_decision(
            "adaptive_mfa", risk, True, False
        )
        self.assertEqual(decision, "MFA_REQUIRED")

    def test_first_login(self):
        risk = calculate_risk()
        risk["first_login"] = True

        decision = authentication_decision(
            "adaptive_mfa", risk, False, False
        )
        self.assertEqual(decision, "MFA_SETUP")


if __name__ == "__main__":
    unittest.main(verbosity=2)
