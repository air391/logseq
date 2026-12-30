import * as oauth from 'oauth4webapi'

export const windowsRedirect = 'http://localhost:8765/auth/callback'
export const androidRedirect = 'io.github.air391.logseq.notes:/oidc'

export function endpoint(value) {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      url.hostname === 'logseq.io' || url.hostname.endsWith('.logseq.io') ||
      url.hostname === 'logseq.com' || url.hostname.endsWith('.logseq.com')) {
    throw Error('Invalid self-hosted endpoint')
  }
  return url.href.replace(/\/+$/, '')
}

export function settings(issuer, clientId, sync) {
  if (!/^[A-Za-z0-9_.-]{1,128}$/.test(clientId)) throw Error('Invalid public client')
  return { issuer: endpoint(issuer), clientId, sync: endpoint(sync) }
}

export async function discover(profile, transport) {
  const issuer = new URL(profile.issuer)
  const client = { client_id: profile.clientId, id_token_signed_response_alg: 'RS256' }
  const options = {
    [oauth.customFetch]: async (address, init) => {
      if (new URL(endpoint(address)).origin !== issuer.origin) throw Error('Unexpected origin')
      return transport(address, init)
    }
  }
  const server = await oauth.processDiscoveryResponse(issuer, await oauth.discoveryRequest(issuer, options))
  for (const key of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
    if (new URL(endpoint(server[key])).origin !== issuer.origin) throw Error('Issuer origin mismatch')
  }
  return { server, client, options }
}

async function verify(ctx, response, tokens, previous) {
  const claims = oauth.getValidatedIdTokenClaims(tokens)
  if (!claims || !claims.email || !claims.sub || claims.aud !== ctx.client.client_id ||
      (previous && claims.sub !== previous.sub)) throw Error('Invalid identity')
  await oauth.validateApplicationLevelSignature(ctx.server, response, ctx.options)
  const refresh = tokens.refresh_token || previous?.refresh
  if (!refresh) throw Error('Missing refresh token')
  return { id: tokens.id_token, access: tokens.access_token, refresh, sub: claims.sub,
    until: claims.exp * 1000, wrap: previous?.wrap || oauth.generateRandomCodeVerifier() }
}

export async function login(ctx, redirect, authorize) {
  if (![windowsRedirect, androidRedirect].includes(redirect)) throw Error('Invalid redirect')
  const { server, client, options } = ctx
  const verifier = oauth.generateRandomCodeVerifier()
  const state = oauth.generateRandomState()
  const nonce = oauth.generateRandomNonce()
  const url = new URL(server.authorization_endpoint)
  url.search = new URLSearchParams({
    client_id: client.client_id, redirect_uri: redirect, response_type: 'code',
    scope: 'openid email profile', nonce, state, code_challenge_method: 'S256',
    code_challenge: await oauth.calculatePKCECodeChallenge(verifier)
  })
  // Only interactive Android sign-ins should ask the browser to reauthenticate.
  if (redirect === androidRedirect) url.searchParams.set('prompt', 'login')
  const callback = new URL(await authorize(url.href))
  if (callback.href.split('?')[0] !== redirect || callback.hash) throw Error('Invalid callback')
  const params = oauth.validateAuthResponse(server, client, callback, state)
  const response = await oauth.authorizationCodeGrantRequest(server, client, oauth.None(),
    params, redirect, verifier, options)
  const tokens = await oauth.processAuthorizationCodeResponse(server, client, response,
    { expectedNonce: nonce, requireIdToken: true })
  return verify(ctx, response, tokens)
}

export async function renew(ctx, previous) {
  const { server, client, options } = ctx
  const response = await oauth.refreshTokenGrantRequest(server, client, oauth.None(), previous.refresh, options)
  const tokens = await oauth.processRefreshTokenResponse(server, client, response)
  return verify(ctx, response, tokens, previous)
}
