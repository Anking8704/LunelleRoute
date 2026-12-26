// JNI adapter for the CMFA build of Mihomo. All names and JSON cross JNI as
// UTF-8.
#include <jni.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern void coreInit(const char *, const char *, const char *, int);
extern void reset(void), stopTun(void);
extern int startTun(int, const char *, const char *, const char *, const char *,
                    void *);
extern void load(void *, const char *),
    notifyInstalledAppsChanged(const char *), notifyDnsChanged(const char *);
extern char *queryGroupNames(int), *queryGroup(const char *, const char *);
extern int patchSelector(const char *, const char *);
extern void (*mark_socket_func)(void *, int),
    (*complete_func)(void *, const char *), (*release_object_func)(void *);
extern int (*query_socket_uid_func)(void *, int, const char *, const char *);
extern void queryNow(uint64_t *, uint64_t *),
    queryTotal(uint64_t *, uint64_t *);
extern void subscribeLogcat(void *);
extern int (*logcat_received_func)(void *, const char *);
static jmethodID route_event;
static JavaVM *vm;
static jmethodID protect_socket, socket_owner, completed;
static atomic_int observe_gate = 0;
static JNIEnv *environment(int *attached) {
  JNIEnv *e = NULL;
  *attached =
      ((*vm)->GetEnv(vm, (void **)&e, JNI_VERSION_1_6) == JNI_EDETACHED);
  if (*attached && (*vm)->AttachCurrentThread(vm, &e, NULL) != JNI_OK)
    return NULL;
  return e;
}
static void leave(JNIEnv *e, int attached) {
  if ((*e)->ExceptionCheck(e))
    (*e)->ExceptionClear(e);
  if (attached)
    (*vm)->DetachCurrentThread(vm);
}
static jbyteArray bytes(JNIEnv *e, const char *s) {
  if (!s)
    return NULL;
  size_t n = strlen(s);
  jbyteArray b = (*e)->NewByteArray(e, (jsize)n);
  if (b)
    (*e)->SetByteArrayRegion(e, b, 0, (jsize)n, (const jbyte *)s);
  return b;
}
static char *cstring(JNIEnv *e, jbyteArray a) {
  int n = (*e)->GetArrayLength(e, a);
  char *s = calloc((size_t)n + 1, 1);
  if (!s) {
    (*e)->ThrowNew(e, (*e)->FindClass(e, "java/lang/OutOfMemoryError"),
                   "core input");
    return NULL;
  }
  (*e)->GetByteArrayRegion(e, a, 0, n, (jbyte *)s);
  return s;
}
static void mark(void *obj, int fd) {
  int a;
  JNIEnv *e = environment(&a);
  if (!e)
    return;
  (*e)->CallVoidMethod(e, (jobject)obj, protect_socket, fd);
  leave(e, a);
}
static int owner(void *obj, int proto, const char *src, const char *dst) {
  int a;
  JNIEnv *e = environment(&a);
  if (!e)
    return -1;
  jstring s = (*e)->NewStringUTF(e, src), d = (*e)->NewStringUTF(e, dst);
  int uid = (*e)->CallIntMethod(e, (jobject)obj, socket_owner, proto, s, d);
  if ((*e)->ExceptionCheck(e))
    uid = -1;
  (*e)->DeleteLocalRef(e, s);
  (*e)->DeleteLocalRef(e, d);
  leave(e, a);
  return uid;
}
static void finish(void *obj, const char *error) {
  int a;
  JNIEnv *e = environment(&a);
  if (!e)
    return;
  jbyteArray b = bytes(e, error);
  (*e)->CallVoidMethod(e, (jobject)obj, completed, b);
  if (b)
    (*e)->DeleteLocalRef(e, b);
  leave(e, a);
}
static void release(void *obj) {
  int a;
  JNIEnv *e = environment(&a);
  if (!e)
    return;
  (*e)->DeleteGlobalRef(e, (jobject)obj);
  leave(e, a);
}
static int received(void *obj, const char *json) {
  // Fast zero-overhead gate: when no Java observer or probe is listening, return
  // immediately without strlen, strstr, JNI thread attach, or heap allocation.
  if (!atomic_load_explicit(&observe_gate, memory_order_relaxed) || !json)
    return 0;
  // Drop unrelated or oversized log lines before allocating any Java objects.
  // Go escapes the arrow in JSON. Check the arrow only after Java decodes the message.
  size_t len = strlen(json);
  if (len == 0 || len > 4096)
    return 0;
  if (!strstr(json, " using ") && !strstr(json, " error: "))
    return 0;
  int attached;
  JNIEnv *e = environment(&attached);
  if (!e)
    return 0;
  jbyteArray data = bytes(e, json);
  if (data) {
    (*e)->CallVoidMethod(e, (jobject)obj, route_event, data);
    (*e)->DeleteLocalRef(e, data);
  }
  leave(e, attached);
  return 0;
}
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *v, void *reserved) {
  vm = v;
  JNIEnv *e;
  if ((*vm)->GetEnv(vm, (void **)&e, JNI_VERSION_1_6) != JNI_OK)
    return JNI_ERR;
  jclass service = (*e)->FindClass(e, "app/lunelle/route/RouteService");
  jclass result = (*e)->FindClass(e, "app/lunelle/route/Core$Result");
  if (!service || !result)
    return JNI_ERR;
  protect_socket = (*e)->GetMethodID(e, service, "markSocket", "(I)V");
  socket_owner = (*e)->GetMethodID(e, service, "queryOwner",
                                   "(ILjava/lang/String;Ljava/lang/String;)I");
  completed = (*e)->GetMethodID(e, result, "finish", "([B)V");
  if (!protect_socket || !socket_owner || !completed)
    return JNI_ERR;
  jclass event_class = (*e)->FindClass(e, "app/lunelle/route/RouteEvents");
  if (!event_class)
    return JNI_ERR;
  route_event = (*e)->GetMethodID(e, event_class, "onLine", "([B)V");
  if (!route_event)
    return JNI_ERR;
  logcat_received_func = received;
  mark_socket_func = mark;
  query_socket_uid_func = owner;
  complete_func = finish;
  release_object_func = release;
  return JNI_VERSION_1_6;
}
#define API(x) Java_app_lunelle_route_Core_##x
JNIEXPORT void JNICALL API(init)(JNIEnv *e, jclass c, jbyteArray path,
                                 jint sdk) {
  char *p = cstring(e, path);
  if (p) {
    coreInit(p, "1.3.6", "cmfa-2.11.37", sdk);
    free(p);
  }
}
JNIEXPORT void JNICALL API(loadConfig)(JNIEnv *e, jclass c, jbyteArray path,
                                       jobject cb) {
  char *p = cstring(e, path);
  if (p) {
    load((*e)->NewGlobalRef(e, cb), p);
    free(p);
  }
}
JNIEXPORT jint JNICALL API(start)(JNIEnv *e, jclass c, jint fd, jboolean v6,
                                  jboolean hijack, jboolean legacyStack, jobject service) {
  const char *gateway =
      v6 ? "172.19.0.1/30,fdfe:dcba:9876::1/126" : "172.19.0.1/30";
  const char *portal = v6 ? "172.19.0.2,fdfe:dcba:9876::2" : "172.19.0.2";
  return startTun(fd, legacyStack ? "gvisor" : "mips", gateway, portal,
                  hijack ? (v6 ? "0.0.0.0,::" : "0.0.0.0") : portal,
                  (*e)->NewGlobalRef(e, service));
}
JNIEXPORT void JNICALL API(stop)(JNIEnv *e, jclass c) {
  stopTun();
  reset();
}
JNIEXPORT void JNICALL API(packages)(JNIEnv *e, jclass c, jbyteArray list) {
  char *v = cstring(e, list);
  if (v) {
    notifyInstalledAppsChanged(v);
    free(v);
  }
}
JNIEXPORT void JNICALL API(dns)(JNIEnv *e, jclass c, jbyteArray list) {
  char *v = cstring(e, list);
  if (v) {
    notifyDnsChanged(v);
    free(v);
  }
}
JNIEXPORT jbyteArray JNICALL API(groups)(JNIEnv *e, jclass c) {
  char *s = queryGroupNames(0);
  jbyteArray r = bytes(e, s);
  free(s);
  return r;
}
JNIEXPORT jbyteArray JNICALL API(group)(JNIEnv *e, jclass c, jbyteArray name) {
  char *n = cstring(e, name);
  if (!n)
    return NULL;
  char *s = queryGroup(n, "Default");
  jbyteArray r = bytes(e, s);
  free(s);
  free(n);
  return r;
}
JNIEXPORT jboolean JNICALL API(select)(JNIEnv *e, jclass c, jbyteArray group,
                                       jbyteArray name) {
  char *g = cstring(e, group), *n = cstring(e, name);
  int ok = g && n && patchSelector(g, n);
  free(g);
  free(n);
  return ok != 0;
}

JNIEXPORT void JNICALL API(traffic)(JNIEnv *e, jclass c, jlongArray array) {
  if ((*e)->GetArrayLength(e, array) < 4)
    return;
  uint64_t up, down, total_up, total_down;
  queryNow(&up, &down);
  queryTotal(&total_up, &total_down);
  jlong values[4] = {(jlong)up, (jlong)down, (jlong)total_up,
                     (jlong)total_down};
  (*e)->SetLongArrayRegion(e, array, 0, 4, values);
}
JNIEXPORT void JNICALL API(observe)(JNIEnv *e, jclass c, jobject listener) {
  subscribeLogcat((*e)->NewGlobalRef(e, listener));
}

JNIEXPORT void JNICALL API(setObserving)(JNIEnv *e, jclass c, jboolean on) {
  atomic_store_explicit(&observe_gate, on ? 1 : 0, memory_order_relaxed);
}

JNIEXPORT jbyteArray JNICALL API(selectors)(JNIEnv *e, jclass c) {
  char *s = queryGroupNames(1);
  jbyteArray result = bytes(e, s);
  free(s);
  return result;
}
