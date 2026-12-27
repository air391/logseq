const {ipcMain, shell} = require('electron')
const http = require('node:http')
const redirect = 'http://localhost:8765/auth/callback'

function authorize(target) {
  const state=target.searchParams.get('state')
  if (!state || target.searchParams.get('redirect_uri') !== redirect) throw Error('Invalid callback')
  return new Promise((resolve,reject)=>{
    const server=http.createServer((req,res)=>{
      let url
      try { url=new URL(req.url,redirect) } catch { res.writeHead(400).end(); return }
      if (req.method!=='GET' || req.headers.host!=='localhost:8765' ||
          url.origin+url.pathname!==redirect || url.searchParams.get('state')!==state) {
        res.writeHead(400).end()
        return
      }
      res.writeHead(200,{'Content-Type':'text/plain','Cache-Control':'no-store',
        'Content-Security-Policy':"default-src 'none'",'Connection':'close'})
      res.end('Return to the app to finish signing in.')
      done(null,{url:url.href})
    })
    const timer=setTimeout(()=>done(Error('Login timeout')),180000)
    function done(e,v){
      clearTimeout(timer)
      server.close()
      if(e)reject(e)
      else resolve(v)
    }
    server.on('error',done)
    server.listen(8765,'localhost',()=>shell.openExternal(target.href).catch(done))
  })
}
ipcMain.handle('private-oidc',async(event,method,data)=>{
  if(event.senderFrame!==event.sender.mainFrame ||
     !event.senderFrame.url.startsWith('lsp://logseq.com/'))throw Error('Unexpected caller')
  const url=new URL(data.url)
  if(url.protocol!=='https:' || url.username || url.password || url.hash)throw Error('HTTPS required')
  if(method==='authorize' && url.pathname.endsWith('/protocol/openid-connect/auth'))return authorize(url)
  if(method!=='request' || !/\/(?:\.well-known\/openid-configuration|protocol\/openid-connect\/(?:token|certs))$/.test(url.pathname))throw Error('Unexpected endpoint')
  const res=await fetch(url,{method:data.body?'POST':'GET',body:data.body||undefined,
    headers:data.body?{'Content-Type':'application/x-www-form-urlencoded'}:{},
    redirect:'error',signal:AbortSignal.timeout(15000)})
  const body=await res.text()
  if(body.length>1048576)throw Error('Unexpected response')
  return {status:res.status,body}
})
