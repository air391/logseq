import test from 'node:test'
import assert from 'node:assert/strict'
import {settings, discover, login, renew, windowsRedirect, androidRedirect} from './protocol.mjs'
import {generateKeyPairSync, sign} from 'node:crypto'

const issuer = 'https://login.example.org/realms/test'
const profile = settings(issuer, 'public-test', 'https://sync.example.org')
const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength:2048})
const json = data => Buffer.from(JSON.stringify(data)).toString('base64url')
function fixture(options = {}) {
  let nonce, challenge
  async function transport(address, init) {
    const path = new URL(address).pathname
    if (path.endsWith('openid-configuration')) return Response.json({
      issuer, authorization_endpoint:issuer+'/auth', token_endpoint:options.endpoint || issuer+'/token',
      jwks_uri:issuer+'/certs', response_types_supported:['code']
    })
    if (path.endsWith('/certs')) return Response.json({keys:[publicKey.export({format:'jwk'})]})
    assert.equal(path, '/realms/test/token')
    const form = new URLSearchParams(init.body)
    assert.equal(form.get('client_secret'), null)
    const refreshing = form.get('grant_type') === 'refresh_token'
    if (refreshing) assert.equal(form.get('refresh_token'), 'first')
    else {
      const digest = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(form.get('code_verifier')))
      assert.equal(Buffer.from(digest).toString('base64url'), challenge)
    }
    const now = Math.floor(Date.now()/1000)
    const jwt = json({alg:'RS256'})+'.'+json({iss:issuer,sub:'unit-test',aud:profile.clientId,
      iat:now,exp:now+300,email:'test@example.org',nonce:options.nonce || nonce})
    const signature = sign('sha256', Buffer.from(jwt), privateKey)
    if (options.invalid) signature[0] ^= 1
    return Response.json({access_token:'access', token_type:'Bearer',
      id_token:jwt+'.'+signature.toString('base64url'),refresh_token:refreshing?'second':'first'})
  }
  function browser(address) {
    const q = new URL(address).searchParams
    assert.equal(q.get('code_challenge_method'), 'S256')
    nonce=q.get('nonce')
    challenge=q.get('code_challenge')
    return q.get('redirect_uri')+'?code=test&state='+(options.state||q.get('state'))
  }
  return {transport,browser}
}
for (const redirect of [windowsRedirect,androidRedirect]) {
  test('authorization and refresh '+redirect,async()=>{
    const f=fixture()
    const ctx=await discover(profile,f.transport)
    const first=await login(ctx,redirect,f.browser)
    const second=await renew(ctx,first)
    assert.equal(second.refresh,'second')
    assert.equal(second.wrap,first.wrap)
  })
}
for (const option of [{invalid:true},{nonce:'wrong'},{state:'wrong'}]) {
  test('reject invalid '+Object.keys(option)[0],async()=>{
    const f=fixture(option)
    await assert.rejects(login(await discover(profile,f.transport),windowsRedirect,f.browser))
  })
}
test('reject unexpected endpoint',async()=>{
  assert.throws(()=>settings(issuer,'app','http://example.org'))
  await assert.rejects(discover(profile,fixture({endpoint:'https://example.com/token'}).transport))
})
