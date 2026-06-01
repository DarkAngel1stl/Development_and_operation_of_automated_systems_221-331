#define NOMINMAX

#include <iostream>
#include <string>
#include <limits>
#include <cstring>
#include <tchar.h>

#include "sgx_urts.h"
#include "sgx_error.h"
#include "LabEnclave3_u.h"

#define ENCLAVE_FILE _T("LabEnclave3.signed.dll")

void print_sgx_error_message(sgx_status_t status) {
    std::cerr << "SGX error code: 0x" << std::hex << status << std::dec;
    switch (status) {
    case SGX_SUCCESS:
        std::cerr << " (Success)";
        break;
    case SGX_ERROR_INVALID_PARAMETER:
        std::cerr << " (Invalid parameter)";
        break;
    case SGX_ERROR_UNEXPECTED:
        std::cerr << " (Unexpected error)";
        break;
    case SGX_ERROR_ENCLAVE_LOST:
        std::cerr << " (Enclave lost)";
        break;
    default:
        std::cerr << " (Unknown error)";
        break;
    }
    std::cerr << std::endl;
}

int main()
{
    std::cout << "=== SGX-Protected Table Access ===" << std::endl;

    sgx_enclave_id_t my_enclave_id = 0;
    sgx_status_t my_status = SGX_SUCCESS;
    sgx_launch_token_t my_token = { 0 };
    int launch_updated = 0;

    std::cout << "Creating SGX enclave..." << std::endl;

    my_status = sgx_create_enclave(ENCLAVE_FILE, SGX_DEBUG_FLAG, &my_token, &launch_updated, &my_enclave_id, NULL);

    if (my_status != SGX_SUCCESS) {
        std::cerr << "ERROR: Failed to create enclave. ";
        print_sgx_error_message(my_status);
        std::cin.get();
        return -1;
    }

    std::cout << "Enclave created successfully! EID: " << my_enclave_id << std::endl;

    char user_choice;
    do {
        int target_index;
        std::cout << "Enter record index to retrieve (0-4): ";

        while (!(std::cin >> target_index)) {
            std::cout << "Invalid input! Please enter a number (0-4): ";
            std::cin.clear();
            std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
        }
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');

        const size_t output_buf_size = 256;
        char output_buffer[output_buf_size] = { 0 };

        sgx_status_t ecall_status = get_record(my_enclave_id, &my_status, target_index, output_buffer, output_buf_size);

        if (ecall_status == SGX_SUCCESS) {
            if (my_status == SGX_SUCCESS) {
                std::cout << "\n[SECURE OUTPUT] Record #" << target_index << ": " << output_buffer << std::endl;
            }
            else if (my_status == SGX_ERROR_INVALID_PARAMETER) {
                std::cout << "\n[WARNING] Record #" << target_index << " does not exist!" << std::endl;
            }
            else {
                std::cout << "\n[ERROR] Enclave returned: ";
                print_sgx_error_message(my_status);
            }
        }
        else {
            std::cerr << "\n[ERROR] Failed to call enclave! ";
            print_sgx_error_message(ecall_status);
        }

        std::cout << "\nQuery another record? (y/n): ";
        std::cin >> user_choice;
        // И здесь
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');

    } while (user_choice == 'y' || user_choice == 'Y');

    std::cout << "\nDestroying enclave..." << std::endl;

    my_status = sgx_destroy_enclave(my_enclave_id);
    if (my_status == SGX_SUCCESS) {
        std::cout << "Enclave destroyed successfully." << std::endl;
    }

    std::cout << "Press Enter to exit...";
    std::cin.get();

    return 0;
}