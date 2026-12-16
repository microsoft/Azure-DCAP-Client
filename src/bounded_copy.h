// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once
#ifndef BOUNDED_COPY_H
#define BOUNDED_COPY_H

// Bounded replacement for memcpy, which is banned by Liquid SystemsADM.10082.
// Windows uses memcpy_s; glibc has no memcpy_s, so Linux checks the bounds
// itself and copies with std::copy_n.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>

// Copies count bytes from src to dst, which has dst_capacity writable bytes.
// Copies nothing and returns false on null pointers or count > dst_capacity.
inline bool bounded_copy(
    void* dst,
    size_t dst_capacity,
    const void* src,
    size_t count)
{
    if (count == 0)
    {
        return true;
    }

    if (dst == nullptr || src == nullptr || count > dst_capacity)
    {
        return false;
    }

#ifdef __LINUX__
    std::copy_n(
        static_cast<const uint8_t*>(src), count, static_cast<uint8_t*>(dst));
    return true;
#else
    return memcpy_s(dst, dst_capacity, src, count) == 0;
#endif
}

// Same as bounded_copy, with the writable region given as [dst, dst_end).
// Throws std::overflow_error if the copy does not fit.
inline void bounded_copy_or_throw(
    void* dst,
    const void* dst_end,
    const void* src,
    size_t count)
{
    const auto* begin = static_cast<const uint8_t*>(dst);
    const auto* end = static_cast<const uint8_t*>(dst_end);
    if (begin == nullptr || end == nullptr || end < begin ||
        !bounded_copy(dst, static_cast<size_t>(end - begin), src, count))
    {
        throw std::overflow_error("bounded_copy: destination buffer too small");
    }
}

#endif
