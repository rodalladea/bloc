# Sign in to a web application with bloc

The web application is the OIDC client. It sends a person to bloc to sign in
and handles their return to its HTTPS callback. Its backend uses the client
secret to exchange the returned code for tokens and establishes its own session.

## Register the application

1. Open the application's sign-in or single sign-on settings. Choose a custom
   OpenID Connect provider and find the callback URL it supplies. For a custom
   backend, use the HTTPS route handled by its OIDC client library.
2. In the bloc realm, open **Applications → Register application**. Enter the
   name users should see and paste that exact callback URL.
3. Save the one-time client secret in the application's server-side secret store.
   Choose **Open client setup**. For an existing client, open its name under
   **Applications**, then choose **Client setup**.

## Configure the provider in the application

| Application setting | Value |
| --- | --- |
| Issuer or authority | Copy **Issuer URL** from Client setup. It identifies this realm. |
| Discovery or metadata URL | Use the address of **Discovery document** if the application asks for a metadata URL. The document lists the authorization, token, UserInfo and signing-key endpoints. |
| Client ID | Copy the ID for this application. |
| Client secret | Use the saved secret on the backend. Keep it out of browser code and source control. |
| Grant and response type | Authorization Code (`authorization_code`), response type `code`. |
| PKCE | Required, using `S256`. |
| Token endpoint authentication | HTTP Basic (`client_secret_basic`). |
| Scope | Start with `openid`. Enable display name or email in bloc before requesting `profile` or `email`. |
| Callback or redirect URI | Select one of the exact URLs registered in bloc, including its path and any query string. |

**Download configuration** saves these non-secret connection values in
`bloc-oidc.json`. Use the values for the corresponding fields in your
application. A custom backend can also read this file directly.

For example, this initializes a provider for a Node.js backend using
`openid-client` 6.9.1. Place the downloaded file beside the module and supply
`OIDC_CLIENT_SECRET` through the backend's secret store.

Copy the [provider module](../templates/applications/node-provider.mjs), also available under
**Client setup → Node.js backend example**.

Use this provider in the application's login and callback routes. Have the
library generate a fresh PKCE verifier, S256 challenge, state and nonce for
each sign-in. Bind the verifier, state and nonce to the initiating browser's
server-side session. On return, check state and nonce, exchange the code with
the verifier and establish the application session using the validated issuer
and subject. The library's [authorization code example](https://github.com/panva/openid-client/blob/v6.9.1/examples/oidc.ts)
shows the login and callback operations.

## Try the first sign-in

1. In bloc, select **Settings → Enable sign-in → Save application**. The
   operator must have initialized an active signing key for this realm.
2. Start at the web application's sign-in page and choose the provider. Use an
   active realm user. Complete MFA and consent when the realm requires them.
3. After the callback, the web application should show the signed-in user.

If the callback is rejected, compare the application's redirect URI character
for character with the registered URL. If client authentication fails, check
the client ID, the latest secret and the HTTP Basic setting. A lost secret can
be rotated under **Settings → Client credentials**. Rotation takes effect
immediately, so update the backend secret when you rotate it. For signing-key
setup, see the [operator runbook](realm-oidc-operations.md#normal-provisioning-and-rollover).
