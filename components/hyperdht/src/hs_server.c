#include <stdlib.h>

#include "hs_hyperdht.h"

// Server side is implemented in a later step; these stubs keep the API linkable.
bool hs__server_on_request(hs_hyperdht_t *hd, const hs_dht_request_t *req) { return false; }
hs_server_t *hs_server_create(hs_hyperdht_t *hd, const hs_server_callbacks_t *cb, void *data) { return NULL; }
int hs_server_listen(hs_server_t *s, const hs_keypair_t *keypair) { return -1; }
void hs_server_close(hs_server_t *s) {}
