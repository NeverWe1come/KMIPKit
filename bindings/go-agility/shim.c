#include "shim.h"

#include "_cgo_export.h"

static void finding(void *user, const kmip_agility_finding *found) {
    goAgilityFinding((uintptr_t)user, (kmip_agility_finding *)found);
}

static void change(void *user, const kmip_agility_change *changed) {
    goAgilityChange((uintptr_t)user, (kmip_agility_change *)changed);
}

kmip_status kmipkit_agility_go_on_finding(const kmip_agility_guard *guard, uintptr_t handle,
                                          kmip_agility_error **error) {
    return kmip_agility_guard_on_finding(guard, handle ? finding : NULL, (void *)handle, error);
}

kmip_status kmipkit_agility_go_on_change(const kmip_agility_store *store, uintptr_t handle,
                                         kmip_agility_error **error) {
    return kmip_agility_store_on_change(store, handle ? change : NULL, (void *)handle, error);
}
