// Temporary: Guard Malloc inside the sandbox: its messages, its memory use, and ordinary programs that must stay quiet.
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { macExecPolicy } from '../sandbox-execute.mjs';
test('try', { skip: process.platform !== 'darwin', timeout: 300000 }, async () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'try-'))), scratch = path.join(root, 'scratch'); fs.mkdirSync(scratch);
  const head = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n';
  const P = {
    'twice32.c': head + 'int main(void){char*volatile p=malloc(32);free(p);free(p);return 0;}',
    'twice600.c': head + 'int main(void){char*volatile p=malloc(600);free(p);free(p);return 0;}',
    'wrongfree.c': head + 'int main(void){char*volatile p=malloc(600);free(p+16);return 0;}',
    'past1.c': head + 'int main(void){char*volatile p=malloc(64);for(int i=0;i<=64;i++)p[i]=1;free(p);return 0;}',
    'aborts.c': head + 'int main(void){fprintf(stderr,"cannot open settings\\n");abort();}',
    'stack.c': head + 'void f(int n){char b[16];for(volatile int i=0;i<n;i++)b[i]=65;puts(b);}int main(void){f(80);return 0;}',
    'many.c': head + 'int main(void){for(int i=0;i<200000;i++){char*p=malloc(40);p[0]=1;}puts("done");return 0;}',
    'churn.c': head + 'int main(void){for(int i=0;i<200000;i++){char*volatile p=malloc(40);p[0]=1;free(p);}puts("done");return 0;}',
    'plainc.c': head + '#include <time.h>\nint cmp(const void*a,const void*b){return *(int*)a-*(int*)b;}int main(void){int*v=malloc(1001*sizeof(int));for(int i=0;i<1001;i++)v[i]=(i*7919)%1001;qsort(v,1001,4,cmp);char*s=strdup("hello world");s=realloc(s,33);strcat(s," again");time_t t=time(0);struct tm*m=localtime(&t);char b[64];strftime(b,64,"%F",m);FILE*f=fopen("out.txt","w");fprintf(f,"%s %d %s\\n",s,v[10],b);fclose(f);f=fopen("/etc/none","r");if(!f)puts("no file");free(s);free(v);return 0;}',
    'cpp.cpp': '#include <atomic>\n#include <iostream>\n#include <map>\n#include <memory>\n#include <mutex>\n#include <regex>\n#include <sstream>\n#include <string>\n#include <thread>\n#include <vector>\nstruct A{std::atomic<int> n{0};char tail[5];std::mutex m;};int main(){std::map<std::string,std::vector<int>> m;for(int i=0;i<300;i++)m["k"+std::to_string(i%17)].push_back(i);auto p=std::make_shared<A>();std::vector<std::thread> t;for(int i=0;i<4;i++)t.emplace_back([p]{for(int j=0;j<100;j++){std::lock_guard<std::mutex> g(p->m);p->n++;}});for(auto&x:t)x.join();std::stringstream s;s<<p->n<<" "<<m.size();std::cout<<std::regex_replace(s.str(),std::regex("[0-9]+"),"n")<<std::endl;try{throw std::runtime_error("x");}catch(std::exception&e){std::cout<<e.what()<<std::endl;}return 0;}',
    'objc.m': '#import <Foundation/Foundation.h>\nint main(void){@autoreleasepool{NSMutableDictionary*d=[NSMutableDictionary new];for(int i=0;i<200;i++)d[[NSString stringWithFormat:@"k%d",i]]=@[@(i),@"v",[NSDate date].description];NSData*j=[NSJSONSerialization dataWithJSONObject:d options:NSJSONWritingSortedKeys error:nil];NSLog(@"%lu",(unsigned long)j.length);[j writeToFile:@"o.json" atomically:YES];dispatch_group_t g=dispatch_group_create();for(int i=0;i<8;i++)dispatch_group_async(g,dispatch_get_global_queue(0,0),^{[NSProcessInfo.processInfo.globallyUniqueString length];});dispatch_group_wait(g,DISPATCH_TIME_FOREVER);}return 0;}',
    'swift.swift': 'import Foundation\nstruct R: Codable { var a: [String: Int]; var b: String? }\nvar r = R(a: [:], b: nil)\nfor i in 0..<300 { r.a["k\\(i)"] = i }\nlet d = try JSONEncoder().encode(r); let back = try JSONDecoder().decode(R.self, from: d)\nprint(back.a.count, "é ü 漢".uppercased(), Date().timeIntervalSince1970 > 0)\n',
  };
  const tool = { '.c': ['/usr/bin/cc'], '.cpp': ['/usr/bin/c++', '-std=c++17'], '.m': ['/usr/bin/cc', '-fobjc-arc', '-framework', 'Foundation'], '.swift': ['/usr/bin/swiftc'] };
  for (const [name, body] of Object.entries(P)) {
    const src = path.join(root, name), target = src.replace(/\.\w+$/, ''), [cc, ...flags] = tool[path.extname(name)]; fs.writeFileSync(src, body);
    execFileSync(cc, [...(cc.endsWith('swiftc') ? [] : ['-O0', '-w']), ...flags, '-o', target, src], { stdio: 'pipe' });
    const policy = macExecPolicy({ root, target }) + '\n(allow process-exec (literal "/usr/bin/env"))';
    for (const [label, vars] of [['plain', []], ['guard', ['DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib']]]) {
      const t0 = Date.now(), child = spawn('/usr/bin/sandbox-exec', ['-p', policy, '/usr/bin/env', ...vars, target], { env: { PATH: '/usr/bin:/bin', HOME: scratch, TMPDIR: scratch }, cwd: scratch, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
      let err = '', top = 0; child.stderr.on('data', (c) => { err += c; }); child.stdout.on('data', () => {});
      const watch = setInterval(() => { try { top = Math.max(top, Number(execFileSync('/bin/ps', ['-o', 'rss=', '-p', String(child.pid)], { encoding: 'utf8' }))); } catch { /* gone */ } if (Date.now() - t0 > 20000) process.kill(-child.pid, 'SIGKILL'); }, 50);
      const [code, signal] = await new Promise((r) => child.on('close', (...a) => r(a))); clearInterval(watch);
      console.log('TRY', name.padEnd(12), label, String(code).padEnd(5), String(signal).padEnd(8), `${Date.now() - t0} ms`, `${Math.round(top / 1024)} MB`, JSON.stringify(label === 'guard' ? err.replace(/GuardMalloc\[\S+\]: (?: - .*|Allocations .*|version .*)\n?/g, '').slice(-420) : err.slice(-200)));
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
});
