#include "LabEnclave3_t.h"

#include "sgx_trts.h"

#include <string.h>

static const char* data_store[] = {
    "Admin: Has all permissions.",
    "User1: Permission to read.",
    "User2: Permission to read and write.",
    "Guest: Permission to read public data only.",
    "Manager: Permission to read, write, and delete."
};
static const int data_store_size = sizeof(data_store) / sizeof(data_store[0]);

sgx_status_t get_record(int index, char* out_data, size_t out_data_len) {
    if (index < 0 || index >= data_store_size) {
        return SGX_ERROR_INVALID_PARAMETER; 
    }

    const char* record = data_store[index];
    size_t record_len = strlen(record) + 1; 

    if (out_data_len < record_len) {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    memcpy(out_data, record, record_len);

    return SGX_SUCCESS;
}
