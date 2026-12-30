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
    assert.equal(q.get('prompt'), q.get('redirect_uri') === androidRedirect ? 'login' : null)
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

test('Android loads graphs only from the signed-in server and clears the session',async t=>{
  const f=fixture()
  const values=new Map()
  const urls=[]
  let stored
  globalThis.window={
    localStorage:{
      setItem:(k,v)=>values.set(k,v),getItem:k=>values.get(k),removeItem:k=>values.delete(k)
    },
    Capacitor:{nativePromise:async(plugin,method,data)=>{
      assert.equal(plugin,'PrivateOidc')
      if(method==='authorize')return {url:f.browser(data.url)}
      if(method==='graphList'){
        urls.push(data.url)
        assert.equal(data.token.split('.').length,3)
        return {status:200,body:JSON.stringify({graphs:[{'graph-name':'test'}]})}
      }
      const res=await f.transport(data.url,{body:data.body})
      return {status:res.status,body:await res.text()}
    }}
  }
  t.after(()=>{delete globalThis.window})
  await import('./client.mjs?androidTest')
  const auth=window.privateOidc
  const save=async value=>{stored=value;return true}
  const url=profile.sync+'/graphs'
  await assert.rejects(auth.graphList(url))
  await auth.signIn(issuer,profile.clientId,profile.sync,save)
  await assert.rejects(auth.graphList('https://other.example.org/graphs'))
  await assert.rejects(auth.graphList(url+'?test'))
  assert.equal((await (await auth.graphList(url)).json()).graphs.length,1)
  await import('./client.mjs?androidRestart')
  const restored=window.privateOidc
  await restored.resume(async()=>stored,save)
  assert.equal((await restored.graphList(url)).status,200)
  restored.clear()
  await assert.rejects(restored.graphList(url))
  assert.deepEqual(urls,[url,url])
})

test('Notes isolates the production callback and rejects other issuers before opening the browser', async t=>{
  assert.equal(androidRedirect, 'io.github.air391.logseq.notes:/oidc')
  const values = new Map()
  globalThis.window = {
    notesDeployment:profile,
    localStorage:{getItem:k=>values.get(k),removeItem:k=>values.delete(k)},
    Capacitor:{nativePromise:async()=>assert.fail('unexpected request')}
  }
  t.after(()=>{delete globalThis.window})
  await import('./client.mjs?notesTest')
  const auth=window.privateOidc
  assert.equal(auth.preset,true)
  assert.deepEqual(auth.profile(),profile)
  await assert.rejects(auth.signIn(issuer,profile.clientId,'https://lab.example.org'),/changing server/)
  auth.clear()
  assert.deepEqual(auth.profile(),profile)
  await assert.rejects(auth.resume(()=>assert.fail('unexpected read')),/Signed out/)
  const f=fixture()
  await assert.rejects(login(await discover(profile,f.transport),androidRedirect,
    u=>f.browser(u).replace(androidRedirect,'io.github.air391.logseq:/oidc')),/Invalid callback/)
})
