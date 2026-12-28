-- Self-approval of access policy changes is allowed by default.
-- OIDC_POLICY_TWO_PERSON_APPROVAL=true restores the two-administrator rule in the application.
ALTER TABLE "OidcPolicyDecision" DROP CONSTRAINT IF EXISTS "OidcPolicyDecision_two_person_check";
