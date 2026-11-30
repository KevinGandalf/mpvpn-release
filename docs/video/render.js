// node render.js DIR id duration out.mp4  – renders one scene at 1080p30, piped to ffmpeg
const {chromium}=require('playwright');const fs=require('fs');const path=require('path');const {spawn}=require('child_process');
const [D,id,dur,out]=process.argv.slice(2);const d=+dur,N=Math.round(d*30);
(async()=>{const b=await chromium.launch();const p=await b.newPage({viewport:{width:1920,height:1080}});const errs=[];p.on('pageerror',e=>errs.push(String(e)));
await p.route('http://v/**',r=>{const f=path.join(D,new URL(r.request().url()).pathname);r.fulfill({body:fs.readFileSync(f),contentType:f.endsWith('.json')?'application/json':'text/html'})});
await p.goto('http://v/scenes.html');await p.evaluate(()=>window.__ready);
const ff=spawn('ffmpeg',['-v','error','-y','-f','image2pipe','-framerate','30','-c:v','mjpeg','-i','-','-c:v','libx264','-crf','18','-preset','veryfast','-pix_fmt','yuv420p','-r','30',out],{stdio:['pipe','inherit','inherit']});
for(let i=0;i<N;i++){await p.evaluate(([id,t,d])=>render(id,t,d),[id,i/30,d]);const buf=await p.screenshot({type:'jpeg',quality:92});if(!ff.stdin.write(buf))await new Promise(r=>ff.stdin.once('drain',r))}
ff.stdin.end();const code=await new Promise(r=>ff.on('close',r));await b.close();if(errs.length)console.error(id,errs);process.exit(code)})();
