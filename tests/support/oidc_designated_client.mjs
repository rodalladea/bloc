// Adaptation of the designated openid-client 6.9.1 reference RP for the live bloc fixture.
import https from 'node:https';
import fs from 'node:fs';
import readline from 'node:readline';
import {pathToFileURL} from 'node:url';
import path from 'node:path';

const rp = await import(pathToFileURL(path.join(process.env.BLOC_REFERENCE_MODULES, 'openid-client/build/index.js')).href);
const jose = await import(pathToFileURL(path.join(process.env.BLOC_REFERENCE_MODULES, 'jose/dist/webapi/index.js')).href);
const issuer = process.env.BLOC_REFERENCE_ISSUER;
const redirect = process.env.BLOC_REFERENCE_CALLBACK || 'https://rp.example.test:4444/callback';
const ca = fs.readFileSync(process.env.BLOC_TEST_TLS_CA || process.env.BLOC_TEST_TLS_CERT);
const configurations = new Map();
const interactions = new Map();
const sessions = new Map();
const previous = new Map();
const previousAccess = new Map();
let tokenFailure;
let exchanges = 0;

// Connect to the loopback proxy while retaining TLS hostname and certificate verification.
function loopbackFetch(input, options = {}) {
  const target = new URL(input);
  if (target.origin !== 'https://bloc.example.test:4443') throw new Error('unexpected issuer origin');
  const headers = Object.fromEntries(new Headers(options.headers).entries());
  headers.host = 'bloc.example.test:4443';
  const body = options.body == null ? undefined : Buffer.from(String(options.body));
  if (body) headers['content-length'] = String(body.length);
  return new Promise((resolve, reject) => {
    const req = https.request({hostname:'127.0.0.1',port:Number(process.env.BLOC_REFERENCE_PORT || 4443),servername:'bloc.example.test',ca,method:options.method || 'GET',path:target.pathname + target.search,headers}, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const bytes = Buffer.concat(chunks);
        if (target.href === issuer + '/oidc/token') {
          exchanges++;
          if (res.statusCode >= 400) {
            try {
              const result = JSON.parse(bytes);
              if (Object.keys(result).length === 1 && typeof result.error === 'string')
                tokenFailure = {status:res.statusCode, error:result.error};
            } catch { /* No credit for a malformed error response. */ }
          }
        }
        resolve(new Response(bytes, {status:res.statusCode,headers:res.headers}));
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
async function configuration(client, secret) {
  if (!configurations.has(client)) {
    const config = await rp.discovery(new URL(issuer), client, {}, rp.ClientSecretBasic(secret), {
      [rp.customFetch]:loopbackFetch,
      execute:[rp.enableNonRepudiationChecks],
    });
    configurations.set(client, config);
  }
  return configurations.get(client);
}
async function action(input) {
  if (input.operation === 'start') {
    const config = await configuration(input.client,input.secret);
    const verifier = rp.randomPKCECodeVerifier();
    const state = rp.randomState();
    const nonce = rp.randomNonce();
    const query = {redirect_uri:redirect,scope:'openid',state,nonce,code_challenge:await rp.calculatePKCECodeChallenge(verifier),code_challenge_method:'S256'};
    if (input.prompt) query.prompt=input.prompt;
    const target = rp.buildAuthorizationUrl(config,query);
    interactions.set(state,{config,verifier,nonce,client:input.client});
    return {url:target.href};
  }
  if (input.operation === 'finish' || input.operation === 'refused_exchange') {
    tokenFailure = undefined;
    const before = exchanges;
    const url = new URL(input.url);
    if (url.origin + url.pathname !== redirect || url.hash ||
        url.searchParams.getAll('state').length !== 1 ||
        url.searchParams.getAll('code').length !== 1 ||
        url.searchParams.get('iss') !== issuer) throw new Error('invalid callback');
    const state = url.searchParams.get('state');
    const flow = interactions.get(state);
    if (!flow) throw new Error('unknown state');
    interactions.delete(state);
    let tokens;
    try {
      tokens = await rp.authorizationCodeGrant(flow.config,url,{pkceCodeVerifier:flow.verifier,expectedState:state,expectedNonce:flow.nonce,idTokenExpected:true});
    } catch (error) {
      if (input.operation === 'refused_exchange' && tokenFailure && exchanges === before + 1) return tokenFailure;
      throw error;
    }
    if (exchanges !== before + 1 || input.operation !== 'finish') throw new Error('unexpected exchange');
    const claims = tokens.claims();
    const info = await rp.fetchUserInfo(flow.config,tokens.access_token,claims.sub);
    if (claims.iss !== issuer || Object.keys(info).length !== 1 || info.sub !== claims.sub) throw new Error('unexpected claims');
    const response = await loopbackFetch(issuer + '/oidc/jwks');
    if (response.status !== 200) throw new Error('JWKS unavailable');
    const verified = await jose.jwtVerify(tokens.id_token,jose.createLocalJWKSet(await response.json()),{issuer,audience:flow.client});
    const signatureVerified = verified.protectedHeader.alg === 'RS256' && verified.payload.sub === claims.sub;
    if (!signatureVerified || verified.payload.nonce !== flow.nonce) throw new Error('invalid ID token');
    sessions.set(flow.client, verified.protectedHeader.kid);
    if (!previous.has(flow.client)) previous.set(flow.client,tokens.id_token);
    if (!previousAccess.has(flow.client)) previousAccess.set(flow.client,tokens.access_token);
    return {iss:claims.iss,sub:claims.sub,kid:jose.decodeProtectedHeader(tokens.id_token).kid,signature_verified:signatureVerified};
  }
  if (input.operation === 'compromise_notice') {
    if (input.issuer !== issuer || !sessions.has(input.client)) throw new Error('unknown relying party');
    const affected = sessions.get(input.client) === input.kid;
    const invalidated = configurations.delete(input.client);
    if (affected) sessions.delete(input.client);
    return {invalidated, affected, active:sessions.has(input.client)};
  }
  if (input.operation === 'jwks') {
    const response = await loopbackFetch(issuer + '/oidc/jwks');
    if (response.status !== 200) throw new Error('JWKS unavailable');
    return {kids:(await response.json()).keys.map(key=>key.kid)};
  }
  if (input.operation === 'old_access_status') {
    const token=previousAccess.get(input.client);
    if (!token) throw new Error('no previous access token');
    const response=await loopbackFetch(issuer + '/oidc/userinfo',{headers:{authorization:'Bearer ' + token}});
    if (response.status === 401) {
      const body = await response.json();
      return {status:response.status,error:body.error,challenge:response.headers.get('www-authenticate')};
    }
    return {status:response.status};
  }
  if (input.operation === 'verify_previous') {
    const token=previous.get(input.client);
    if (!token) throw new Error('no previous ID token');
    const response=await loopbackFetch(issuer + '/oidc/jwks');
    if (response.status !== 200) throw new Error('JWKS unavailable');
    const verified=await jose.jwtVerify(token,jose.createLocalJWKSet(await response.json()),{issuer,audience:input.client});
    return {sub:verified.payload.sub,kid:verified.protectedHeader.kid,signature_verified:verified.protectedHeader.alg === 'RS256' && typeof verified.payload.sub === 'string'};
  }
  throw new Error('unknown operation');
}
for await (const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})) {
  try { process.stdout.write(JSON.stringify({ok:true,result:await action(JSON.parse(line))}) + '\n'); }
  catch (error) {
    const safeMessages = new Set(['something went wrong', 'unexpected HTTP response status code', 'unexpected response content-type', 'parsing error occured', 'invalid response encountered', 'unexpected JSON attribute value encountered', 'unexpected JWT claim value encountered']);
    const message = safeMessages.has(error.message) ? error.message : '';
    process.stdout.write(JSON.stringify({ok:false,error:error.code || error.name || 'error', detail:error.error || error.cause?.error || '', message}) + '\n');
  }
}
