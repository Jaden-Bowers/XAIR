#ifndef XAIR_PLATFORM_H
#define XAIR_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef struct { volatile LONG value; } xair_atomic_bool;
typedef struct { INIT_ONCE value; } xair_once;
typedef struct { SRWLOCK value; } xair_mutex;
typedef struct { CONDITION_VARIABLE value; } xair_condition;
typedef struct { HANDLE handle; void *context; } xair_thread;
#define XAIR_ONCE_INIT { INIT_ONCE_STATIC_INIT }
#else
#include <pthread.h>
#include <stdatomic.h>
typedef struct { atomic_bool value; } xair_atomic_bool;
typedef struct { pthread_once_t value; } xair_once;
typedef struct { pthread_mutex_t value; } xair_mutex;
typedef struct { pthread_cond_t value; } xair_condition;
typedef struct { pthread_t handle; void *context; int active; } xair_thread;
#define XAIR_ONCE_INIT { PTHREAD_ONCE_INIT }
#endif

typedef int (*xair_thread_fn)(void *argument);

void xair_atomic_bool_init(xair_atomic_bool *value, int initial);
void xair_atomic_bool_store(xair_atomic_bool *value, int desired);
int xair_atomic_bool_load(const xair_atomic_bool *value);
void xair_call_once(xair_once *once, void (*function)(void));
int xair_mutex_init(xair_mutex *mutex);
void xair_mutex_destroy(xair_mutex *mutex);
void xair_mutex_lock(xair_mutex *mutex);
void xair_mutex_unlock(xair_mutex *mutex);
int xair_condition_init(xair_condition *condition);
void xair_condition_destroy(xair_condition *condition);
void xair_condition_wait(xair_condition *condition, xair_mutex *mutex);
void xair_condition_signal(xair_condition *condition);
void xair_condition_broadcast(xair_condition *condition);
int xair_thread_create(xair_thread *thread, xair_thread_fn function, void *argument);
int xair_thread_join(xair_thread *thread, int *out_result);
void xair_sleep_milliseconds(uint32_t milliseconds);
uint64_t xair_monotonic_milliseconds(void);

#endif
