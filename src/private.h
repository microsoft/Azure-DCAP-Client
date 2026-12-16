// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once
#ifndef PRIVATE_H
#define PRIVATE_H

#include "dcap_provider.h"
#include <string>

extern sgx_ql_logging_function_t logger_callback;

///////////////////////////////////////////////////////////////////////////////
// Various internal functions which are not exported.
///////////////////////////////////////////////////////////////////////////////
// Lets the compiler check every log() format string against its arguments.
#if defined(__GNUC__)
#define DCAP_PRINTF_FORMAT_STRING
#define DCAP_PRINTF_CHECK(fmt_index, args_index) \
    __attribute__((format(printf, fmt_index, args_index)))
#else
#include <sal.h>
#define DCAP_PRINTF_FORMAT_STRING _Printf_format_string_
#define DCAP_PRINTF_CHECK(fmt_index, args_index)
#endif

void log(
    sgx_ql_log_level_t level,
    DCAP_PRINTF_FORMAT_STRING const char* fmt,
    ...) DCAP_PRINTF_CHECK(2, 3);
void log_message(sgx_ql_log_level_t level, const char* message);
#endif
