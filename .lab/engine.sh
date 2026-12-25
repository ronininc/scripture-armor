cc --version | head -2; sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 "model name" /proc/cpuinfo
cd scripture-armor && node --test test/mobile-engine.test.mjs; code=$?
# the hostile tool, once more by hand: how each one ends, and what the engine said
cd .. ; A=android/companion/app/src; C=$A/main/cpp; T=$(mktemp -d); cc -O2 -D_GNU_SOURCE -std=gnu11 -w -o $T/run $A/test/cpp/run-engine.c $C/engine.c $C/quickjs/quickjs.c $C/quickjs/dtoa.c $C/quickjs/libregexp.c $C/quickjs/libunicode.c -lm -lpthread || exit 1
i=0; for js in 'globalThis.armorRead=async()=>{for(;;);}' 'globalThis.armorRead=async()=>{for(;;){try{for(;;);}catch{}}}' 'globalThis.armorRead=async()=>{const a=[];for(;;)a.push(new Uint8Array(1e7).fill(1));}' 'globalThis.armorRead=async()=>{const f=()=>f()+1;return f();}'; do i=$((i+1)); echo "$js" > $T/x.js; $T/run $T/x.js $([ $i -lt 3 ] && echo 1 || echo 10) $T > $T/o 2> $T/e; echo "hostile $i: exit $?: $(head -c 200 $T/o) $(head -c 400 $T/e)"; done
mkdir $T/f; cp $(find scripture-armor -name '*.mjs' -size -14k -not -path '*/fixtures/*' | sort | head -100) $T/f/ 2>/dev/null; ls $T/f | wc -l; du -sk $T/f
( time $T/run scripture-armor/mobile/mobile-tools.js 300 $T/f $(ls $T/f) > $T/o ) 2>&1; head -c 150 $T/o; exit $code
