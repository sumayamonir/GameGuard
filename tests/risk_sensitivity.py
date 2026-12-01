from risk_engine import calculate_risk, RISK_WEIGHTS
from adaptive_auth import authentication_decision

original = RISK_WEIGHTS.copy()

models = {
    "Original": [30, 25, 35, 10],
    "Model A": [25, 30, 35, 10],
    "Model B": [35, 20, 30, 15],
    "Model C": [25, 25, 25, 25]
}

scenarios = {
    "Normal": {},
    "Unknown device": {"unknown_device": True},
    "Changed IP": {"changed_ip": True},
    "Failed attempts": {"failed_attempts": 3},
    "Unusual time": {"unusual_time": True},
    "IP + Time": {
        "changed_ip": True,
        "unusual_time": True
    },
    "Combined risk": {
        "unknown_device": True,
        "changed_ip": True,
        "unusual_time": True
    }
}

keys = [
    "unknown_device",
    "changed_ip",
    "failed_attempts",
    "unusual_time"
]

try:
    for model, weights in models.items():
        RISK_WEIGHTS.update(dict(zip(keys, weights)))
        prompts = 0

        print(f"\n=== {model}: {weights} ===")

        for name, inputs in scenarios.items():
            risk = calculate_risk(**inputs)
            risk["first_login"] = False

            decision = authentication_decision(
                "adaptive_mfa",
                risk,
                mfa_enabled=True,
                trusted_device=not inputs.get(
                    "unknown_device", False
                )
            )

            prompts += int(decision == "MFA_REQUIRED")

            print(f"{name:18} | {risk['score']:3} | "
                  f"{risk['level']:6} | {decision}")

        print(f"MFA challenges: {prompts}/7")

finally:
    RISK_WEIGHTS.update(original)

print("\nTotal evaluations: 28")
print("Original weights restored.")
print("Sensitivity analysis completed.")
