import { readFile } from 'node:fs/promises';
import * as client from 'openid-client';

const settings = JSON.parse(
  await readFile(new URL('./bloc-oidc.json', import.meta.url), 'utf8')
);
const secret = process.env.OIDC_CLIENT_SECRET;
if (!secret) throw new Error('Set OIDC_CLIENT_SECRET on the server');

export const provider = await client.discovery(
  new URL(settings.issuer),
  settings.client_id,
  {},
  client.ClientSecretBasic(secret),
  { execute: [client.enableNonRepudiationChecks] }
);
