/* Armor's own sealed engine: the QuickJS virtual machine, compiled into the app.
 * Only the language itself is built in. The parts of QuickJS that touch files, the
 * network, other programs or the clock (quickjs-libc) are not in this repository, so
 * the tools have nothing to call that could reach outside. */
#include "engine.h"
#include "quickjs/quickjs.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int out_of_time(JSContext *ctx, void *deadline) {
    (void)ctx;
    return now_seconds() > *(double *)deadline;
}

static char *copy_text(const char *s) {
    size_t n = strlen(s) + 1;
    char *c = malloc(n);
    if (c) memcpy(c, s, n);
    return c;
}

static char *text_of(JSContext *ctx, JSValue v, const char *fallback) {
    const char *s = JS_ToCString(ctx, v);
    char *c = copy_text(s ? s : fallback);
    if (s) JS_FreeCString(ctx, s);
    return c;
}

char *armor_run(const char *script, size_t script_size, const armor_file *files, int count,
                size_t memory_limit, int seconds, int *ok) {
    double deadline = now_seconds() + seconds;
    char *out = NULL;
    *ok = 0;
    JSRuntime *rt = JS_NewRuntime();
    if (!rt) return copy_text("The engine could not start.");
    JS_SetMemoryLimit(rt, memory_limit);
    JS_SetMaxStackSize(rt, 768 * 1024);
    JS_SetInterruptHandler(rt, out_of_time, &deadline);
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) { JS_FreeRuntime(rt); return copy_text("The engine could not start."); }

    JSValue global = JS_GetGlobalObject(ctx), list = JS_UNDEFINED, call = JS_UNDEFINED, promise = JS_UNDEFINED;
    JSValue loaded = JS_Eval(ctx, script, script_size, "mobile-tools.js", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(loaded)) goto failed;
    JS_FreeValue(ctx, loaded);

    list = JS_NewArray(ctx);
    if (JS_IsException(list)) goto failed;
    for (int i = 0; i < count; i++) {
        JSValue f = JS_NewObject(ctx);
        JS_SetPropertyStr(ctx, f, "name", JS_NewString(ctx, files[i].name));
        JS_SetPropertyStr(ctx, f, "data", JS_NewArrayBufferCopy(ctx, files[i].data, files[i].size));
        if (JS_SetPropertyUint32(ctx, list, (uint32_t)i, f) < 0) goto failed;
    }
    call = JS_GetPropertyStr(ctx, global, "armorRead");
    promise = JS_Call(ctx, call, JS_UNDEFINED, 1, &list);
    if (JS_IsException(promise)) goto failed;
    while (JS_PromiseState(ctx, promise) == JS_PROMISE_PENDING) {
        JSContext *job;
        int r = JS_ExecutePendingJob(rt, &job);
        if (r < 0) goto failed;
        if (r == 0) { out = copy_text("The tools stopped without an answer."); goto done; }
    }
    {
        JSValue result = JS_PromiseResult(ctx, promise);
        if (JS_PromiseState(ctx, promise) == JS_PROMISE_FULFILLED) {
            JSValue json = JS_JSONStringify(ctx, result, JS_UNDEFINED, JS_UNDEFINED);
            if (!JS_IsException(json) && JS_IsString(json)) { out = text_of(ctx, json, ""); *ok = out != NULL; }
            JS_FreeValue(ctx, json);
        } else out = text_of(ctx, result, "The tools stopped early.");
        JS_FreeValue(ctx, result);
    }
    goto done;

failed:
    if (now_seconds() > deadline) out = copy_text("The tools took too long and were stopped. Try fewer files.");
    else { JSValue e = JS_GetException(ctx); out = text_of(ctx, e, "The tools ran out of memory. Try fewer files."); JS_FreeValue(ctx, e); }
done:
    if (!out) { out = copy_text("The tools ran out of memory. Try fewer files."); *ok = 0; }
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, call);
    JS_FreeValue(ctx, list);
    JS_FreeValue(ctx, global);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return out;
}
