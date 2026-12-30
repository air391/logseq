import { windowsRedirect, androidRedirect, settings, discover, login, renew } from './protocol.mjs'

// Only the public profile is stored in the web view. Native storage owns the session.
const key = 'private-oidc-v1'
const win = !!window.apis?.invoke
const preset = !win && window.notesDeployment
  ? Object.freeze(settings(window.notesDeployment.issuer, window.notesDeployment.clientId, window.notesDeployment.sync))
  : null
const call = (method, data) => win
  ? window.apis.invoke('private-oidc', [method, data])
  : window.Capacitor.nativePromise('PrivateOidc', method, data)

async function transport(url, init) {
  const result = await call('request', {url, body: init.body?.toString() ?? ''})
  return new Response(result.body, {status:result.status, headers:{'content-type':'application/json'}})
}

let context, session, inFlight, generation = 0
const storage = window.localStorage
const profile = () => {
  if (preset) return preset
  const config = JSON.parse(storage.getItem(key) || 'null')
  return config ? settings(config.issuer, config.clientId, config.sync) : null
}
const same = (a,b) => a && b && a.issuer === b.issuer && a.clientId === b.clientId && a.sync === b.sync
const check = (n) => { if (n !== generation) throw Error('Login canceled') }
const getPublicState = () => ({id:session.id, access:session.access, wrap:session.wrap})
async function save(config, value, persist, n) {
  check(n)
  if (!await persist(JSON.stringify({refresh:value.refresh, wrap:value.wrap, sub:value.sub, config}))) throw Error('Secure storage unavailable')
  check(n)
  storage.setItem(key, JSON.stringify(config))
  session={...value, config}
  return getPublicState()
}
async function signIn(issuer, client, sync, persist) {
  if (inFlight) throw Error("Session is busy")
  const config=settings(issuer,client,sync)
  const previous = profile()
  if (previous && !same(config,previous)) throw Error("Sign out before changing server")
  const n=++generation
  const ctx=await discover(config,transport)
  check(n)
  const value=await login(ctx,win?windowsRedirect:androidRedirect,
    async url=>(await call('authorize',{url})).url)
  check(n)
  context=ctx
  return save(config,value,persist,n)
}
async function resume(read,persist) {
  if (inFlight) return inFlight
  const n=generation
  const config=profile()
  if (!config) throw Error('No saved identity')
  if (!session && !storage.getItem(key)) throw Error('Signed out')
  const run=async()=>{
    const saved=session || JSON.parse(await read())
    check(n)
    if (!same(config,saved?.config)) throw Error('Profile changed')
    if (saved.id && saved.until > Date.now()+45000) { session=saved; return getPublicState() }
    const ctx=context || await discover(settings(config.issuer,config.clientId,config.sync),transport)
    check(n)
    context=ctx
    return save(config,await renew(ctx,saved),persist,n)
  }
  inFlight=run().finally(()=>{if(n===generation)inFlight=null})
  return inFlight
}
function clear() {
  generation++
  context=session=inFlight=null
  storage.removeItem(key)
}
// Only the configured graph list may use this native transport.
async function graphList(url) {
  const config=profile()
  const n=generation
  if (win || !session?.id || !same(config,session.config) ||
      url !== config.sync+'/graphs' || session.until <= Date.now()) throw Error('No active session')
  const result=await call('graphList',{url,token:session.id})
  check(n)
  return new Response(result.body || null,{status:result.status,headers:{'content-type':'application/json'}})
}
window.privateOidc=Object.freeze({signIn,resume,clear,profile,graphList,preset:!!preset})
