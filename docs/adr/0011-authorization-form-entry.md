# 0011 · OIDC authorization form entry

Status: proposed. The [behavior](../behaviors/realm-oidc-sign-in.md#authorization-entry--agreed-for-v0110)
follows the maintainer's v0.11.0 decision and
[OpenID Connect Core §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).

## Context and decision

GET alone excludes form callers. Accept a query on GET or a single
application/x-www-form-urlencoded body on POST at the same realm authorization
endpoint. Bound the body at 16,384 encoded bytes, reject mixed sources and
duplicate decoded names, and apply the same source budget before decoding.

## Consequences and alternatives

Merging sources would allow conflicting client or callback values. Cross-site
entry may initiate an interaction. It grants no permission to make a decision.
Check the exact registered callback before redirecting errors and require S256,
current authority and browser-bound CSRF on local decisions. The 303 callback
uses the query response mode so the browser never resubmits the form there.
A form response or credentials in the token request body would expand the
client contract. Neither is enabled.
