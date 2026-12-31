"""Fast-tier unit tests for the PolicyAuthority / evaluate_abac capability anti-regression guard."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_auth_extractor_encapsulation_guardrails  # noqa: E402


class TestPolicyAuthorityCapabilityGuardrails(unittest.TestCase):
    """Verify AST guard catches Copy/Clone PolicyAuthority and unverified evaluate_abac."""

    def test_rejects_copy_or_clone_policy_authority(self) -> None:
        bad_copy = """
#[derive(Debug, Clone, Copy)]
pub struct PolicyAuthority {
    issuer: &'static str,
}
"""
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            bad_copy, "examples/level-06-web-security/src/policy.rs", errors
        )
        self.assertTrue(
            any("PolicyAuthority" in err and "Copy" in err for err in errors),
            errors,
        )

        bad_clone_only = """
#[derive(Clone)]
pub struct PolicyAuthority {
    issuer: &'static str,
}
"""
        clone_errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            bad_clone_only, "examples/level-06-web-security/src/policy.rs", clone_errors
        )
        self.assertTrue(
            any("PolicyAuthority" in err and "Clone" in err for err in clone_errors),
            clone_errors,
        )

    def test_rejects_evaluate_abac_without_authority_parameter(self) -> None:
        bad_sig = """
pub fn evaluate_abac(
    subject: &SubjectAttributes,
    resource: &ResourceAttributes,
) -> Result<PolicyDecision, PolicyError> {
    if subject.tenant_id != resource.tenant_id {
        return Err(PolicyError::CrossTenantDenied);
    }
    Ok(PolicyDecision::allow())
}
"""
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            bad_sig, "examples/level-06-web-security/src/policy.rs", errors
        )
        self.assertTrue(
            any("evaluate_abac" in err and "PolicyAuthority" in err for err in errors),
            errors,
        )

    def test_rejects_evaluate_abac_that_ignores_authority_verification(self) -> None:
        bad_body = """
pub fn evaluate_abac(
    _authority: &PolicyAuthority,
    subject: &SubjectAttributes,
    resource: &ResourceAttributes,
) -> Result<PolicyDecision, PolicyError> {
    // ct_eq UntrustedAuthority in comment must not fool the guard
    if subject.tenant_id != resource.tenant_id {
        return Err(PolicyError::CrossTenantDenied);
    }
    Ok(PolicyDecision::allow())
}
"""
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            bad_body, "examples/level-06-web-security/src/policy.rs", errors
        )
        self.assertTrue(
            any("evaluate_abac" in err and "UntrustedAuthority" in err for err in errors),
            errors,
        )

    def test_accepts_non_copy_authority_and_constant_time_verified_evaluate_abac(self) -> None:
        good_code = """
pub struct PolicyAuthority {
    issuer: &'static str,
    signing_key: [u8; 32],
}

impl PolicyAuthority {
    pub fn evaluate_abac(
        &self,
        subject: &SubjectAttributes,
        resource: &ResourceAttributes,
    ) -> Result<PolicyDecision, PolicyError> {
        evaluate_abac(self, subject, resource)
    }
}

pub fn evaluate_abac(
    authority: &PolicyAuthority,
    subject: &SubjectAttributes,
    resource: &ResourceAttributes,
) -> Result<PolicyDecision, PolicyError> {
    let expected = authority.compute_subject_tag(subject);
    if !bool::from(subject.authority_tag.ct_eq(&expected)) {
        return Err(PolicyError::UntrustedAuthority);
    }
    if subject.tenant_id != resource.tenant_id {
        return Err(PolicyError::CrossTenantDenied);
    }
    Ok(PolicyDecision::allow())
}
"""
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            good_code, "examples/level-06-web-security/src/policy.rs", errors
        )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
