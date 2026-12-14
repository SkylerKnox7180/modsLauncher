
'use strict'
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict')
const {classify}=require('./rules.cjs')
const output=path.resolve(process.argv[2])
const version=process.env.GITHUB_SHA
const signKey=crypto.createPrivateKey(process.env.SPHERA_SIGNING_KEY)
const access=Buffer.from(process.env.SPHERA_PUBLISH_KEY,'hex')
delete process.env.SPHERA_SIGNING_KEY
delete process.env.SPHERA_PUBLISH_KEY
assert.equal(access.length,32)
assert.match(version,/^[a-f0-9]{40}$/)
const hash=b=>crypto.createHash('sha256').update(b).digest('hex')
const file=n=>path.join(output,n)
const regular=p=>fs.lstatSync(p).isFile()
assert(fs.lstatSync(file('objects')).isDirectory()&&regular(file('index.json')))
const previous=JSON.parse(fs.readFileSync(file('index.json')))
assert(crypto.verify(null,Buffer.from(previous.payload),crypto.createPublicKey(signKey),Buffer.from(previous.signature,'base64')),'Invalid previous signature')
const {keys}=JSON.parse(previous.payload)
function decrypt(key,b,aad){
 const d=crypto.createDecipheriv('aes-256-gcm',key,b.subarray(0,12))
 d.setAuthTag(b.subarray(12,28));d.setAAD(Buffer.from(aad))
 return Buffer.concat([d.update(b.subarray(28)),d.final()])
}
const lookup=hash(access)
assert(keys[lookup],'Publisher access not provisioned')
const master=decrypt(access,Buffer.from(keys[lookup],'base64'),lookup)
function encrypt(bytes,aad){
 const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',master,iv)
 c.setAAD(Buffer.from(aad))
 const body=Buffer.concat([c.update(bytes),c.final()])
 return Buffer.concat([iv,c.getAuthTag(),body])
}
const keep=new Set()
function store(bytes,h){
 const id=crypto.createHmac('sha256',master).update(h).digest('hex'),filename=id+'.bin',dest=file('objects/'+filename)
 if(!fs.existsSync(dest))fs.writeFileSync(dest,encrypt(bytes,h),{flag:'wx'})
 assert(regular(dest))
 assert.equal(hash(decrypt(master,fs.readFileSync(dest),h)),h)
 keep.add(filename)
 return id
}
const files=fs.readdirSync('.').filter(n=>/\.jar$/i.test(n)).sort()
assert(files.length>0&&files.length<=500)
const entries=classify(files).map(m=>{
 assert(regular(m.file))
 const b=fs.readFileSync(m.file);assert.equal(b.readUInt32LE(0),0x04034b50)
 const digest=hash(b),entry={file:m.file,digest,object:store(b,digest)}
 const folder=fs.readdirSync('.',{withFileTypes:true}).find(d=>d.isDirectory()&&!d.name.startsWith('.')&&'m'+Array.from(d.name.toLowerCase(),x=>x.codePointAt(0).toString(16)).join('_')===m.id.replace(/^g\d+v\d+_/,''))
 if(folder)for(const n of fs.readdirSync(folder.name).sort()){
  const f=path.join(folder.name,n)
  if(!regular(f))continue
  const size=fs.statSync(f).size
  if(/\.txt$/i.test(n)&&size<=16384&&!entry.description)entry.description=fs.readFileSync(f,'utf8').trim()
  if(!entry.gif&&/\.(gif|png)$/i.test(n)&&size<=5242880){
   const image=fs.readFileSync(f)
   const png=image.length>=24&&image.subarray(0,8).toString('hex')==='89504e470d0a1a0a'&&image.readUInt32BE(16)<=4096&&image.readUInt32BE(20)<=4096
   const gif=image.length>=10&&/^GIF8[79]a/.test(image.toString('ascii',0,6))&&image.readUInt16LE(6)<=1920&&image.readUInt16LE(8)<=1080
   if(png||gif){entry.gif=hash(image);entry.image=store(image,entry.gif)}
  }
 }
 return entry
})
for(const n of fs.readdirSync(file('objects'))){
 assert.match(n,/^[a-f0-9]{64}\.bin$/)
 if(!keep.has(n))fs.unlinkSync(file('objects/'+n))
}
const manifest=encrypt(Buffer.from(JSON.stringify({version,entries})),'sphera-v1')
assert.deepEqual(JSON.parse(decrypt(master,manifest,'sphera-v1')),{version,entries})
const payload=JSON.stringify({keys,manifest:manifest.toString('base64')})
const signature=crypto.sign(null,Buffer.from(payload),signKey).toString('base64')
const index=JSON.stringify({payload,signature})
for(const secret of [access.toString('hex'),master.toString('hex'),...files])assert(!index.includes(secret))
fs.writeFileSync(file('index.json'),index)
console.log('Verified encrypted pack:',entries.length,'mods,',keep.size,'objects.')

