#include "engine.h"
#include <jni.h>
#include <stdlib.h>
#include <string.h>

static char *bytes_of(JNIEnv *env, jbyteArray a, size_t *size) {
    jsize n = (*env)->GetArrayLength(env, a);
    char *b = malloc((size_t)n + 1);
    if (!b) return NULL;
    (*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)b);
    b[n] = 0;
    *size = (size_t)n;
    return b;
}

/* Answer: one byte (1 = result, 0 = reason it stopped), then UTF-8 text. */
JNIEXPORT jbyteArray JNICALL
Java_org_ronininc_scripturearmor_companion_ArmorEngine_run(JNIEnv *env, jobject self, jbyteArray script,
                                                          jobjectArray names, jobjectArray data, jlong memory, jint seconds) {
    (void)self;
    jsize count = (*env)->GetArrayLength(env, names);
    size_t script_size = 0, ignored;
    int ok = 0, ready = 1;
    char *out = NULL, *text = bytes_of(env, script, &script_size);
    armor_file *files = calloc((size_t)count + 1, sizeof *files);
    if (!text || !files) ready = 0;
    for (jsize i = 0; ready && i < count; i++) {
        jbyteArray name = (*env)->GetObjectArrayElement(env, names, i), body = (*env)->GetObjectArrayElement(env, data, i);
        files[i].name = bytes_of(env, name, &ignored);
        files[i].data = (const uint8_t *)bytes_of(env, body, &files[i].size);
        if (!files[i].name || !files[i].data) ready = 0;
        (*env)->DeleteLocalRef(env, name);
        (*env)->DeleteLocalRef(env, body);
    }
    if (ready) out = armor_run(text, script_size, files, count, (size_t)memory, seconds, &ok);
    const char *say = out ? out : "The phone ran out of memory. Try fewer files.";
    jsize n = (jsize)strlen(say);
    jbyte flag = (jbyte)(out ? ok : 0);
    jbyteArray answer = (*env)->NewByteArray(env, n + 1);
    if (answer) {
        (*env)->SetByteArrayRegion(env, answer, 0, 1, &flag);
        (*env)->SetByteArrayRegion(env, answer, 1, n, (const jbyte *)say);
    }
    for (jsize i = 0; files && i < count; i++) { free((void *)files[i].name); free((void *)files[i].data); }
    free(files); free(text); free(out);
    return answer;
}
