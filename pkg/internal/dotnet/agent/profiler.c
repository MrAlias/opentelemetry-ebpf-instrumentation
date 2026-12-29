// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// The .NET runtime only lets a native profiler replace the code of a method.
// This library is the smallest one that can: Profiler.cs decides what to
// replace, and calls the functions exported here. It has no dependencies, so
// that one file works with every C library.

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define EXPORT __attribute__((visibility("default")))

typedef int32_t hresult;

struct guid {
  uint32_t a;
  uint16_t b, c;
  uint8_t d[8];
};

// Every COM object starts with a pointer to its table of methods.
struct object {
  void *const *methods;
};

enum {
  k_ok = 0,
  k_no_interface = (hresult)0x80004002,
  k_no_thread = (hresult)0x8007000e,
};

enum {
  k_query_interface = 0,
  k_unknown_methods = 3,

  // Positions in ICorProfilerCallback4 and the interfaces that it extends.
  k_initialize_for_attach = k_unknown_methods + 69 + 8,
  k_get_rejit_parameters = k_initialize_for_attach + 3 + 1,
  k_callback_methods = k_initialize_for_attach + 3 + 6,

  // Position in ICorProfilerInfo.
  k_set_event_mask = k_unknown_methods + 13,
  k_event_enable_rejit = 0x00040000,

  // Position in ICorProfilerFunctionControl.
  k_control_set_il = k_unknown_methods + 1,
};

static const struct guid k_iid_profiler_info10 = {
    0x2F1B5152,
    0xC869,
    0x40C9,
    {0xAA, 0x5F, 0x3A, 0xBE, 0x02, 0x6B, 0xD7, 0x20}};

static const struct guid k_callback_interfaces[] = {
    {0x00000000, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}},
    {0x176FBED1,
     0xA55C,
     0x4796,
     {0x98, 0xCA, 0xA9, 0xDA, 0x0E, 0xF8, 0x83, 0xE7}},
    {0x8A8CC829,
     0xCCF2,
     0x49FE,
     {0xBB, 0xAE, 0x0F, 0x02, 0x22, 0x28, 0x07, 0x1A}},
    {0x4FD2ED52,
     0x7731,
     0x4B8D,
     {0x94, 0x69, 0x03, 0xD2, 0xCC, 0x30, 0x86, 0xC5}},
    {0x7B63B2E3,
     0x107D,
     0x4D48,
     {0xB2, 0xF6, 0xF6, 0x1E, 0x22, 0x94, 0x70, 0xD2}},
};

// The code that a method gets when the runtime compiles it again. The managed
// side owns the memory and never frees it.
struct body {
  uint32_t size;
  unsigned char code[];
};

struct method {
  struct method *next;
  uintptr_t module;
  uint32_t token;
  _Atomic(const struct body *) body;
};

static _Atomic(struct object *) profiler_info;
static _Atomic(struct method *) methods;

static hresult ignore(void) { return k_ok; }

static uint32_t reference(void) {
  return 1; // The objects are static.
}

static int same_guid(const struct guid *left, const struct guid *right) {
  const unsigned char *a = (const unsigned char *)left;
  const unsigned char *b = (const unsigned char *)right;
  for (size_t i = 0; i < sizeof(*left); i++) {
    if (a[i] != b[i]) {
      return 0;
    }
  }
  return 1;
}

static hresult query_callback(struct object *self, const struct guid *id,
                              void **result) {
  const size_t count =
      sizeof(k_callback_interfaces) / sizeof(k_callback_interfaces[0]);
  for (size_t i = 0; i < count; i++) {
    if (same_guid(id, &k_callback_interfaces[i])) {
      *result = self;
      return k_ok;
    }
  }
  *result = NULL;
  return k_no_interface;
}

static hresult initialize_for_attach(struct object *self,
                                     struct object *unknown, void *data,
                                     uint32_t size) {
  (void)self, (void)data, (void)size;
  struct object *info = NULL;
  hresult (*query)(struct object *, const struct guid *, void **) =
      unknown->methods[k_query_interface];
  hresult status = query(unknown, &k_iid_profiler_info10, (void **)&info);
  if (status < 0) {
    return status;
  }
  hresult (*set_event_mask)(struct object *, uint32_t) =
      info->methods[k_set_event_mask];
  status = set_event_mask(info, k_event_enable_rejit);
  if (status >= 0) {
    atomic_store(&profiler_info, info);
  }
  return status;
}

static hresult get_rejit_parameters(struct object *self, uintptr_t module,
                                    uint32_t token, struct object *control) {
  (void)self;
  for (struct method *method = atomic_load(&methods); method;
       method = method->next) {
    if (method->module == module && method->token == token) {
      const struct body *body = atomic_load(&method->body);
      hresult (*set_il)(struct object *, uint32_t, const unsigned char *) =
          control->methods[k_control_set_il];
      return set_il(control, body->size, body->code);
    }
  }
  return k_ok;
}

static void *const callback_methods[k_callback_methods] = {
    [0 ... k_callback_methods - 1] = ignore,
    [k_query_interface] = query_callback,
    [1] = reference,
    [2] = reference,
    [k_initialize_for_attach] = initialize_for_attach,
    [k_get_rejit_parameters] = get_rejit_parameters,
};
static struct object callback = {callback_methods};

static hresult create_instance(struct object *self, struct object *outer,
                               const struct guid *id, void **result) {
  (void)self, (void)outer;
  return query_callback(&callback, id, result);
}

static hresult query_factory(struct object *self, const struct guid *id,
                             void **result) {
  (void)id;
  *result = self;
  return k_ok;
}

static void *const factory_methods[] = {query_factory, reference, reference,
                                        create_instance, ignore};
static struct object factory = {factory_methods};

// The runtime calls this after it loaded the library.
EXPORT hresult DllGetClassObject(const struct guid *class_id,
                                 const struct guid *id, void **result) {
  (void)class_id;
  return query_factory(&factory, id, result);
}

EXPORT struct object *obi_profiler_info(void) {
  return atomic_load(&profiler_info);
}

// Adds a method. The caller initializes it, and sends one request at a time.
EXPORT void obi_add_method(struct method *method) {
  method->next = atomic_load(&methods);
  atomic_store(&methods, method);
}

EXPORT void obi_set_body(struct method *method, const struct body *body) {
  atomic_store(&method->body, body);
}

struct call {
  uintptr_t (*function)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
  uintptr_t arguments[5];
  uintptr_t result;
};

static void *run_call(void *argument) {
  struct call *call = argument;
  const uintptr_t *args = call->arguments;
  call->result = call->function(args[0], args[1], args[2], args[3], args[4]);
  return NULL;
}

extern int pthread_create(uintptr_t *thread, const void *attributes,
                          void *(*run)(void *), void *argument);
extern int pthread_join(uintptr_t thread, void **result);

// The runtime refuses to change code on a thread that has run managed code, so
// this uses a new one.
EXPORT hresult obi_call_on_new_thread(struct call *call) {
  uintptr_t thread = 0;
  if (pthread_create(&thread, NULL, run_call, call)) {
    return k_no_thread;
  }
  pthread_join(thread, NULL);
  return k_ok;
}

// Makes the system call directly, because the name of the C library differs
// between systems.
EXPORT void obi_ioctl(long descriptor, unsigned long request,
                      const void *argument) {
#if defined(__x86_64__)
  long number = 16;
  __asm__ volatile("syscall"
                   : "+a"(number)
                   : "D"(descriptor), "S"(request), "d"(argument)
                   : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  register long number __asm__("x8") = 29;
  register long x0 __asm__("x0") = descriptor;
  register unsigned long x1 __asm__("x1") = request;
  register const void *x2 __asm__("x2") = argument;
  __asm__ volatile("svc 0"
                   : "+r"(x0)
                   : "r"(number), "r"(x1), "r"(x2)
                   : "memory");
#else
#error unsupported architecture
#endif
}
