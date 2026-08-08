#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "xair/xair.h"
#include "xair/xair_platform.h"

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct xair_cancel_token {
    xair_atomic_bool requested;
};

#ifdef _WIN32

typedef struct {
    xair_thread_fn function;
    void *argument;
    int result;
} xair_thread_start;

static BOOL CALLBACK xair_once_callback(PINIT_ONCE once, PVOID parameter, PVOID *context) {
    void (*function)(void) = (void (*)(void))parameter;
    (void)once;
    (void)context;
    function();
    return TRUE;
}

static DWORD WINAPI xair_thread_entry(LPVOID parameter) {
    xair_thread_start *start = (xair_thread_start *)parameter;
    start->result = start->function(start->argument);
    return 0;
}

void xair_atomic_bool_init(xair_atomic_bool *value, int initial) {
    value->value = initial ? 1 : 0;
}

void xair_atomic_bool_store(xair_atomic_bool *value, int desired) {
    (void)InterlockedExchange(&value->value, desired ? 1 : 0);
}

int xair_atomic_bool_load(const xair_atomic_bool *value) {
    return InterlockedCompareExchange((volatile LONG *)&value->value, 0, 0) != 0;
}

void xair_call_once(xair_once *once, void (*function)(void)) {
    (void)InitOnceExecuteOnce(&once->value, xair_once_callback, (PVOID)function, NULL);
}

int xair_mutex_init(xair_mutex *mutex) { InitializeSRWLock(&mutex->value); return 1; }
void xair_mutex_destroy(xair_mutex *mutex) { (void)mutex; }
void xair_mutex_lock(xair_mutex *mutex) { AcquireSRWLockExclusive(&mutex->value); }
void xair_mutex_unlock(xair_mutex *mutex) { ReleaseSRWLockExclusive(&mutex->value); }
int xair_condition_init(xair_condition *condition) { InitializeConditionVariable(&condition->value); return 1; }
void xair_condition_destroy(xair_condition *condition) { (void)condition; }
void xair_condition_wait(xair_condition *condition, xair_mutex *mutex) {
    (void)SleepConditionVariableSRW(&condition->value, &mutex->value, INFINITE, 0);
}
void xair_condition_signal(xair_condition *condition) { WakeConditionVariable(&condition->value); }
void xair_condition_broadcast(xair_condition *condition) { WakeAllConditionVariable(&condition->value); }

int xair_thread_create(xair_thread *thread, xair_thread_fn function, void *argument) {
    xair_thread_start *start;
    if (thread == NULL || function == NULL) return 0;
    start = (xair_thread_start *)malloc(sizeof(*start));
    if (start == NULL) return 0;
    start->function = function;
    start->argument = argument;
    start->result = 0;
    thread->handle = CreateThread(NULL, 0, xair_thread_entry, start, 0, NULL);
    if (thread->handle == NULL) { free(start); return 0; }
    thread->context = start;
    return 1;
}

int xair_thread_join(xair_thread *thread, int *out_result) {
    DWORD result;
    xair_thread_start *start;
    if (thread == NULL || thread->handle == NULL) return 0;
    result = WaitForSingleObject(thread->handle, INFINITE);
    if (result != WAIT_OBJECT_0) return 0;
    start = (xair_thread_start *)thread->context;
    if (out_result != NULL) *out_result = start->result;
    free(start);
    (void)CloseHandle(thread->handle);
    thread->handle = NULL;
    thread->context = NULL;
    return 1;
}

void xair_sleep_milliseconds(uint32_t milliseconds) { Sleep(milliseconds); }
uint64_t xair_monotonic_milliseconds(void) { return (uint64_t)GetTickCount64(); }

#else

typedef struct {
    xair_thread_fn function;
    void *argument;
    int result;
} xair_thread_start;

static void *xair_thread_entry(void *parameter) {
    xair_thread_start *start = (xair_thread_start *)parameter;
    start->result = start->function(start->argument);
    return NULL;
}

void xair_atomic_bool_init(xair_atomic_bool *value, int initial) { atomic_init(&value->value, initial != 0); }
void xair_atomic_bool_store(xair_atomic_bool *value, int desired) { atomic_store(&value->value, desired != 0); }
int xair_atomic_bool_load(const xair_atomic_bool *value) { return atomic_load(&value->value) ? 1 : 0; }
void xair_call_once(xair_once *once, void (*function)(void)) { (void)pthread_once(&once->value, function); }
int xair_mutex_init(xair_mutex *mutex) { return pthread_mutex_init(&mutex->value, NULL) == 0; }
void xair_mutex_destroy(xair_mutex *mutex) { (void)pthread_mutex_destroy(&mutex->value); }
void xair_mutex_lock(xair_mutex *mutex) { (void)pthread_mutex_lock(&mutex->value); }
void xair_mutex_unlock(xair_mutex *mutex) { (void)pthread_mutex_unlock(&mutex->value); }
int xair_condition_init(xair_condition *condition) { return pthread_cond_init(&condition->value, NULL) == 0; }
void xair_condition_destroy(xair_condition *condition) { (void)pthread_cond_destroy(&condition->value); }
void xair_condition_wait(xair_condition *condition, xair_mutex *mutex) { (void)pthread_cond_wait(&condition->value, &mutex->value); }
void xair_condition_signal(xair_condition *condition) { (void)pthread_cond_signal(&condition->value); }
void xair_condition_broadcast(xair_condition *condition) { (void)pthread_cond_broadcast(&condition->value); }
int xair_thread_create(xair_thread *thread, xair_thread_fn function, void *argument) {
    xair_thread_start *start;
    if (thread == NULL || function == NULL) return 0;
    thread->context = NULL;
    thread->active = 0;
    start = (xair_thread_start *)malloc(sizeof(*start));
    if (start == NULL) return 0;
    start->function = function;
    start->argument = argument;
    start->result = 0;
    if (pthread_create(&thread->handle, NULL, xair_thread_entry, start) != 0) {
        free(start);
        return 0;
    }
    thread->context = start;
    thread->active = 1;
    return 1;
}
int xair_thread_join(xair_thread *thread, int *out_result) {
    xair_thread_start *start;
    if (thread == NULL || !thread->active || thread->context == NULL) return 0;
    if (pthread_join(thread->handle, NULL) != 0) return 0;
    start = (xair_thread_start *)thread->context;
    if (out_result != NULL) *out_result = start->result;
    free(start);
    thread->context = NULL;
    thread->active = 0;
    return 1;
}
void xair_sleep_milliseconds(uint32_t milliseconds) {
    struct timespec duration;
    duration.tv_sec = (time_t)(milliseconds / UINT32_C(1000));
    duration.tv_nsec = (long)(milliseconds % UINT32_C(1000)) * 1000000L;
    (void)nanosleep(&duration, NULL);
}
uint64_t xair_monotonic_milliseconds(void) {
    struct timespec value;
#if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
#else
    if (timespec_get(&value, TIME_UTC) != TIME_UTC) return 0;
#endif
    return (uint64_t)value.tv_sec * UINT64_C(1000) + (uint64_t)value.tv_nsec / UINT64_C(1000000);
}

#endif

xair_status xair_cancel_token_create(xair_cancel_token **out_token) {
    xair_cancel_token *token;
    if (out_token == NULL) return XAIR_ERR_BAD_ARG;
    token = (xair_cancel_token *)malloc(sizeof(*token));
    if (token == NULL) return XAIR_ERR_OOM;
    xair_atomic_bool_init(&token->requested, 0);
    *out_token = token;
    return XAIR_OK;
}

void xair_cancel_token_destroy(xair_cancel_token *token) { free(token); }
void xair_cancel_token_request(xair_cancel_token *token) { if (token != NULL) xair_atomic_bool_store(&token->requested, 1); }
void xair_cancel_token_reset(xair_cancel_token *token) { if (token != NULL) xair_atomic_bool_store(&token->requested, 0); }
int xair_cancel_token_requested(const xair_cancel_token *token) {
    return token != NULL && xair_atomic_bool_load(&token->requested);
}

void xair_diagnostic_init(xair_diagnostic *diagnostic) {
    if (diagnostic == NULL) return;
    memset(diagnostic, 0, sizeof(*diagnostic));
    diagnostic->block = XAIR_INVALID_ID;
    diagnostic->op = XAIR_INVALID_ID;
    diagnostic->message = diagnostic->message_storage;
}

void xair_diagnostic_set(
    xair_diagnostic *diagnostic,
    xair_status status,
    xair_stage stage,
    uint64_t address,
    uint32_t instruction_id,
    xair_block_id block,
    xair_op_id op,
    const char *message) {
    if (diagnostic == NULL) return;
    xair_diagnostic_init(diagnostic);
    diagnostic->status = status;
    diagnostic->stage = stage;
    diagnostic->address = address;
    diagnostic->instruction_id = instruction_id;
    diagnostic->block = block;
    diagnostic->op = op;
    if (message != NULL) (void)snprintf(diagnostic->message_storage, sizeof(diagnostic->message_storage), "%s", message);
}

void xair_analysis_options_init(xair_analysis_options *options) {
    if (options != NULL) memset(options, 0, sizeof(*options));
}
