# Realm identity provider configuration

An installation administrator opens **Identity providers** in the selected realm.
Create a draft with the exact HTTPS issuer, the confidential client ID assigned
by that issuer, and the display name people should see. Register the callback URL
shown in settings at the provider. Drafts start disabled with **Existing accounts
only**. The first enablement pins the issuer and client ID for that registration.

## Evaluation and emergency disable

v0.10.0 introduced brokering. Before enabling a pilot, the maintainer must
observe both Keycloak identities and confirm offline disable in a running
installation. The v0.11.0 browser fixtures exercise a new employee and an
existing account that requires independent proof and explicit linking.

If the upstream is offline, review and confirm **Disable provider** locally.
A user with no alternative sign-in method may need supervised recovery.
Check the second replica for refusal of pending callbacks, restricted MFA,
sessions, unused codes and UserInfo access. A signed ID token can still
verify until expiry. Coordinate application session review with each owner.
After the provider recovers, re-enable it and require a new sign-in through
the retained link. Independent password and other-provider sessions retain
their own authority.

## Operator provisioning

Supply `BLOC_BROKER_BINDINGS_FILE` as the path of a read-only operator-mounted
JSON file. Limit filesystem access to the service account and the operator.
All replicas serving the realm need the same verifier key and binding contents.
The optional file is loaded at startup. Generate a 32-byte random verifier key
and encode it as unpadded base64url. Store its backup with the other protected
configuration. Generate it separately from the issuer, MFA and admission keys.

The structure below shows the fields for one confidential client. Replace the
example values with operator-provisioned material. The registration UUID is the
one shown in the callback URL.

```json
{
  "verifier_key": "<32 random bytes encoded as base64url>",
  "bindings": [
    {
      "realm": "11111111-1111-4111-8111-111111111111",
      "provider": "22222222-2222-4222-8222-222222222222",
      "revision": 1,
      "issuer": "https://sso.example.org/realms/workforce",
      "client_id": "bloc-workforce",
      "secret": "<upstream client secret>",
      "authorization_endpoint": "https://sso.example.org/realms/workforce/protocol/openid-connect/auth",
      "token_endpoint": "https://sso.example.org/realms/workforce/protocol/openid-connect/token",
      "jwks_uri": "https://sso.example.org/realms/workforce/protocol/openid-connect/certs",
      "addresses": {
        "https://sso.example.org": ["192.0.2.25"]
      }
    }
  ]
}
```

Pin the literal serving IPs for each approved HTTPS origin, including its
nondefault port where applicable. The origin uses a DNS hostname for TLS
hostname verification. The HTTP client connects to the supplied addresses,
disables proxies and redirects, and validates the certificate chain. Include
`ca_pem` in the binding to trust a private CA for these endpoints. Origins
backed by a private network require explicit addresses and the same TLS checks.
Issuer and endpoint strings must match discovery exactly. When endpoints move,
review the trust decision and stage a new revision before enabling it.

Select the matching revision in settings, choose the admission policy and enable
the provider. Verify its escaped label in that realm's sign-in page. Testing
uses the disposable TLS upstream in the broker return suite. Pilot enablement
requires the maintainer's separate review of Keycloak interoperability.

## Upgrade

The forward migration for source-bound primary proofs closes pre-upgrade
restricted MFA flows and temporary recovery forms and links. Those records do
not identify the primary method that created them, so users restart sign-in or
factor recovery after the upgrade. The migration emits one PostgreSQL `NOTICE`
with separate counts for each closed category; the standard `info` application
log records that notice while `bloc database migrate` runs. Retain the migration
output with the upgrade record.

For `max_age=0`, the broker requires a signed upstream `auth_time` no later than
60 seconds ahead of bloc's clock and at or after the provider request. Keep the
provider and bloc clocks synchronized; a later claim is rejected rather than
treated as fresh authentication.

## Rotation and emergency disable

Stage a new positive revision alongside the old material, restart each replica
with that file and then select the new revision in the realm's provider settings.
Each successful save advances the shared registration version. Pending returns
under the former version cannot continue. Monitor a fresh sign-in, then retire
the old material. Treat each (realm, provider, revision) binding as immutable.
Changing the verifier key independently makes outstanding PKCE envelopes unusable.

Use **Disable provider**, review the affected sign-ins and confirm. This action
works while the provider is offline. Keep local sign-in or another independently
usable method available when the affected population needs immediate access.

## Return failures

Ask for the local reference shown on a rejected return. The corresponding
`broker return refused` event carries the correlation ID and HTTP status. Keep
provider codes, token responses, callback query strings and request headers out
of proxy access logs. Start a new sign-in after a timeout or an interrupted
exchange. The consumed callback cannot retry the token request.

Standalone attempts expire after ten minutes or the earlier initiating deadline.
The browser can have five pending attempts. The shared caps are 1,000 per realm
and 10,000 installation-wide. Each admission removes up to 100 expired rows.
The HTTPS connect timeout is three seconds and each request has a five-second
total deadline. Discovery and JWKS are limited to 128 KiB, token responses to
32 KiB. A missing signing key permits one refresh.

Run the targeted two-version fixture from the repository root with
`python3 tests/run_storage.py --target realm_oidc --broker-returns --output <new-external-directory>`.
