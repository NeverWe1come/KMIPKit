/*
 * What the examples need from the system besides the C library: the number
 * of the process, a clock, threads, files and folders. On Linux and macOS
 * it is POSIX; on Windows this file gives the same names over the Windows
 * API, so that the examples are written once. Not an example itself, and
 * nothing a program that uses KMIPKit needs: the library has no such
 * requirement.
 */

#ifndef KMIPKIT_EXAMPLES_PORTABLE_H
#define KMIPKIT_EXAMPLES_PORTABLE_H

#ifdef _WIN32

/* The C library of Windows calls getenv and strdup old-fashioned. */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _CRT_NONSTDC_NO_WARNINGS
#define _CRT_NONSTDC_NO_WARNINGS
#endif

#include <stdlib.h>
#include <string.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define strdup _strdup

#include <direct.h>

static inline int portable_mkdir(const char *path)
{
    return _mkdir(path);
}

static inline int portable_rmdir(const char *path)
{
    return _rmdir(path);
}

/* Renames `from` over `to`, which may exist: 0 if it did. */
static inline int portable_replace(const char *from, const char *to)
{
    return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
}

static inline void portable_sleep(unsigned milliseconds)
{
    Sleep(milliseconds);
}

static inline long portable_process(void)
{
    return (long)GetCurrentProcessId();
}

static inline double portable_milliseconds(void)
{
    LARGE_INTEGER ticks, per_second;
    QueryPerformanceCounter(&ticks);
    QueryPerformanceFrequency(&per_second);
    return (double)ticks.QuadPart * 1000.0 / (double)per_second.QuadPart;
}

/* The few functions of POSIX threads the examples use. */
typedef struct {
    HANDLE handle;
    void *(*function)(void *);
    void *argument;
} *pthread_t;
typedef CRITICAL_SECTION pthread_mutex_t;
typedef CONDITION_VARIABLE pthread_cond_t;

static DWORD WINAPI portable_thread(LPVOID started)
{
    pthread_t thread = started;
    thread->function(thread->argument);
    return 0;
}

static inline int pthread_create(pthread_t *thread, const void *attributes,
                                 void *(*function)(void *), void *argument)
{
    (void)attributes;
    pthread_t started = malloc(sizeof *started);
    if (started == NULL) {
        return 1;
    }
    started->function = function;
    started->argument = argument;
    started->handle = CreateThread(NULL, 0, portable_thread, started, 0, NULL);
    if (started->handle == NULL) {
        free(started);
        return 1;
    }
    *thread = started;
    return 0;
}

static inline int pthread_join(pthread_t thread, void **result)
{
    (void)result;
    WaitForSingleObject(thread->handle, INFINITE);
    CloseHandle(thread->handle);
    free(thread);
    return 0;
}

static inline int pthread_mutex_init(pthread_mutex_t *mutex, const void *attributes)
{
    (void)attributes;
    InitializeCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_destroy(pthread_mutex_t *mutex)
{
    DeleteCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_lock(pthread_mutex_t *mutex)
{
    EnterCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    LeaveCriticalSection(mutex);
    return 0;
}

static inline int pthread_cond_init(pthread_cond_t *condition, const void *attributes)
{
    (void)attributes;
    InitializeConditionVariable(condition);
    return 0;
}

static inline int pthread_cond_destroy(pthread_cond_t *condition)
{
    (void)condition;
    return 0;
}

static inline int pthread_cond_signal(pthread_cond_t *condition)
{
    WakeConditionVariable(condition);
    return 0;
}

static inline int pthread_cond_wait(pthread_cond_t *condition, pthread_mutex_t *mutex)
{
    SleepConditionVariableCS(condition, mutex, INFINITE);
    return 0;
}

#else /* POSIX */

/* Asks the C library for getpid, strdup, nanosleep and clock_gettime. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <pthread.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline int portable_mkdir(const char *path)
{
    return mkdir(path, 0700);
}

static inline int portable_rmdir(const char *path)
{
    return rmdir(path);
}

/* Renames `from` over `to`, which may exist: 0 if it did. */
static inline int portable_replace(const char *from, const char *to)
{
    return rename(from, to);
}

static inline void portable_sleep(unsigned milliseconds)
{
    const struct timespec wait = {(time_t)(milliseconds / 1000), (long)(milliseconds % 1000) * 1000000L};
    nanosleep(&wait, NULL);
}

static inline long portable_process(void)
{
    return (long)getpid();
}

static inline double portable_milliseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec * 1000.0 + (double)now.tv_nsec / 1e6;
}

#endif

#endif /* KMIPKIT_EXAMPLES_PORTABLE_H */
