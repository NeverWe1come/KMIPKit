# Several requests at once: pools

Part of the [C guide](../c-abi.md). A client is one connection, and one
connection carries one request at a time. A program that talks to the
server from several places at once shares a pool of connections. There
are two:

| | `kmip_pool` | `kmip_async_pool` |
|---|---|---|
| A request | Blocks the thread that sends it until the answer arrives. | Returns at once; the answer is given to a function of yours. |
| Threads | Yours: one per request in flight. | One, of the library, for every request in flight. |
| The functions | The same as for one client: `kmip_<operation>`, `kmip_retire`. | `kmip_async_<operation>`, `kmip_async_retire` ([retiring](shortcuts.md#retiring-an-object-kmip_retire)). |
| Needs | Nothing more. | The feature `async` of the library, which is on unless it was built without ([building](building.md#without-the-asynchronous-pool-or-the-probe)). |

What both do when a connection is lost, and what is sent again, is the
same as for one client: [connections.md](../connections.md).

## A pool for several threads

`kmip_pool_new` makes a pool of at most so many connections, from the
same `kmip_options` as `kmip_connect`. Nothing is opened yet: connections
are made when first needed.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#pool -->
```c
kmip_pool *pool = NULL;
/* At most four connections, opened when first needed. */
if (kmip_pool_new(&options, 4, &pool, &error) == KMIP_STATUS_OK) {
    pthread_t threads[8];
    for (int i = 0; i < 8; i++) {
        pthread_create(&threads[i], NULL, worker, pool);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(threads[i], NULL);
    }
    printf("a pool of %zu connections\n", kmip_pool_size(pool));
    /* Once every client it lent has been freed. */
    kmip_pool_free(pool);
}
```

Each thread takes a client, uses it for one unit of work and gives it
back:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#pool-worker -->
```c
static void *worker(void *argument)
{
    kmip_pool *pool = argument; /* the pool is shared; a client is not */
    for (int i = 0; i < 3; i++) {
        kmip_client *client = NULL;
        kmip_error *error = NULL;
        /* Waits if every connection is in use. */
        if (kmip_pool_get(pool, &client, &error) != KMIP_STATUS_OK) {
            fprintf(stderr, "%s\n", kmip_error_message(error));
            kmip_error_free(error);
            return NULL;
        }
        /* One unit of work with it, as with any other client. */
        kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        kmip_discover_versions(client, &request, &response, NULL);
        kmip_response_free(&response);
        /* Back to the pool, still connected. */
        kmip_client_free(client);
    }
    return NULL;
}
```

<!-- c-output: guide#pool -->
```text
a pool of 4 connections
```

| Function | What it does |
|---|---|
| `kmip_pool_get` | Takes a connection, waiting for one if all are in use. With `pool_wait_ms` set in the options, it waits at most that long and then fails with `KMIP_STATUS_POOL_TIMEOUT`. |
| `kmip_pool_try_get` | The same without waiting: if every connection is in use it succeeds and `client` receives null. |
| `kmip_client_free` | Gives a client of a pool back to it, still connected. |
| `kmip_pool_size` | How many connections the pool may have. |
| `kmip_pool_idle` | How many are open and not in use. |
| `kmip_pool_free` | Closes the pool. Every client it lent must have been freed first. |

- The pool itself can be used by every thread at once. A client taken
  from it is, like any client, for one thread at a time.
- The first connection agrees the KMIP version with the server; the
  others speak it without asking.
- A client whose connection fails is not thrown away: it connects again
  by itself when next used.
- Hold a client for one unit of work, not for the life of a thread, or
  the other threads wait.
- What was changed on a lent client (a trace, a credential, a vendor,
  its settings) ends when it goes back: the pool lends every connection as it made it.

[`pool.c`](../../crates/kmipkit-ffi/examples/pool.c) is a complete
program: eight threads encrypt through three connections.

## Without waiting: the asynchronous pool

`kmip_async_<operation>` returns as soon as the request is read. The
answer is given to a *completion function* of yours, on a thread the pool
owns, where all the requests in flight advance: a hundred requests are one
thread, not a hundred.

The completion functions, and what they share with the rest of the
program:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#async-functions -->
```c
struct tally {
    pthread_mutex_t lock;
    const kmip_async_pool *pool;
    int created;
    int destroyed;
    int failed;
};

static void count(struct tally *tally, int *what)
{
    /* The functions run on the pool's thread; the program reads on its own. */
    pthread_mutex_lock(&tally->lock);
    (*what)++;
    pthread_mutex_unlock(&tally->lock);
}

static void on_key_destroyed(void *user, kmip_status status, const void *response,
                             const kmip_error *error)
{
    struct tally *tally = user;
    (void)response;
    (void)error;
    count(tally, status == KMIP_STATUS_OK ? &tally->destroyed : &tally->failed);
}

static void on_key_created(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    struct tally *tally = user;
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        count(tally, &tally->failed);
        return;
    }
    count(tally, &tally->created);
    /* A completion function may give the pool more to do. */
    const kmip_create_response *created = response;
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = created->unique_identifier;
    if (kmip_async_destroy(tally->pool, &destroy, on_key_destroyed, tally, NULL) !=
        KMIP_STATUS_OK) {
        count(tally, &tally->failed);
    }
}
```

And the program that sends twenty requests and waits for them all:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#async -->
```c
kmip_async_pool *async_pool = NULL;
/* Opens the first of at most four connections, and starts the thread. */
if (kmip_async_pool_new(&options, 4, &async_pool, &error) == KMIP_STATUS_OK) {
    struct tally tally = {.pool = async_pool};
    pthread_mutex_init(&tally.lock, NULL);
    for (int i = 0; i < 20; i++) {
        /* Returns as soon as the request is read. */
        if (kmip_async_create(async_pool, &request, on_key_created, &tally, &error) !=
            KMIP_STATUS_OK) {
            /* Not sent, and `on_key_created` will not be called for it. */
            kmip_error_free(error);
            error = NULL;
        }
    }
    /* Waits for every answer, and for the functions they call. */
    kmip_async_pool_free(async_pool);
    printf("%d created, %d destroyed, %d failed\n", tally.created, tally.destroyed,
           tally.failed);
    pthread_mutex_destroy(&tally.lock);
}
```

<!-- c-output: guide#async -->
```text
20 created, 20 destroyed, 0 failed
```

A completion function has this shape, whatever the operation
(`kmip_completion`):

```c
static void on_answer(void *user, kmip_status status, const void *response,
                      const kmip_error *error);
```

| Argument | What |
|---|---|
| `user` | The pointer given with the request. It must stay valid until the function has been called. |
| `status` | How it went: what the blocking function would have returned. |
| `response` | If it went well, the response structure of the operation: cast it to `const kmip_<operation>_response *` (its `size`, set by the library, says which fields it has). For `kmip_async_send_raw`, the payload: a `const kmip_item *`; for `kmip_async_detect_profile`, a `const kmip_detected *`. Otherwise null. |
| `error` | If it did not, the details. Otherwise null. |

The rules a completion function lives by:

| | |
|---|---|
| It is called exactly once for each request that was accepted | If `kmip_async_<operation>` itself fails (a request the library cannot read), the function is never called for it, and the error is returned the usual way. If the library loses a request it accepted (a defect: it panicked), the function is still called, with `KMIP_STATUS_INTERNAL`. |
| It runs on the pool's thread, not on yours | What it shares with the rest of the program needs a lock, as `count` above has. |
| `response` and `error` are lent | They live only during the call. Copy what is kept (`kmip_error_clone` for the error) and free nothing ([memory](memory.md#what-is-lent)). |
| It may send more requests | `kmip_async_<operation>` from inside it is fine, as `on_key_created` does. |
| It must not block for long | Every other answer waits for it. |
| It must not call `kmip_async_pool_free` | It waits for the pool, which is waiting for the function. `kmip_async_request_validate` and `kmip_async_request_preview` are fine: they need no connection. |

| Function | What it does |
|---|---|
| `kmip_async_pool_new` | Makes the pool and starts its thread. It opens the first connection now, to agree the KMIP version: if the server cannot be reached, this is what fails. |
| `kmip_async_pool_free` | Waits until every request given has been answered and its function has returned, closes the connections and stops the thread. This is how a program waits for everything it sent. |
| `kmip_async_pool_version` | The KMIP version the pool speaks. |
| `kmip_async_pool_size`, `kmip_async_pool_idle`, `kmip_async_pool_in_flight` | How many connections it may have, how many are open and free, and how many requests wait for their answer. |
| `kmip_async_send`, `kmip_async_send_with` | What every `kmip_async_<operation>` calls: the operation as a number, and with a `kmip_call` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)). |
| `kmip_async_send_raw` | `kmip_send_raw` through the pool: the completion's `response` is the payload as the server sent it, a `const kmip_item *` lent for the call ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)). |
| `kmip_async_request_validate`, `kmip_async_request_preview` | Check and describe a request as the pool would send it, in the version of KMIP the pool speaks ([diagnostics](diagnostics.md#checking-and-previewing-a-request)). They need no connection: they neither open one nor wait for one, send nothing, and may be called from any thread, a completion function included. |
| `kmip_async_batch_new`, `kmip_async_batch_send` | A batch through the pool ([batches](batches.md#without-waiting)). |
| `kmip_async_retire` | `kmip_retire` through the pool: its requests are sent one after the other on one of its connections, and the completion receives the `kmip_destroy_response` ([retiring an object](shortcuts.md#retiring-an-object-kmip_retire)). |
| `kmip_async_detect_profile` | `kmip_profile_detect` through the pool: the completion's `response` is the `const kmip_detected *`, lent for the call; the profiles it gives live as long as the program, its texts are copied to be kept, and it is not freed ([detecting the server's profile](options.md#loading-a-profile-and-detecting-the-servers)). Only a suggestion: the pool goes on as it was. |

The pool can be used by every thread at once. More requests than
connections is fine: the ones that do not have a connection yet wait for
one inside the pool, without blocking the caller.

There is no way to cancel a request that was given to the pool, and no
way to be told from another event loop (a file descriptor to poll): the
completion function is the only notification. A program with its own
event loop has the function wake it up.

[`async_pool.c`](../../crates/kmipkit-ffi/examples/async_pool.c) is a
complete program, with a condition variable to wait for the answers
without freeing the pool.
