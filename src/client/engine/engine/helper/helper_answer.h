#pragma once

#include <sstream>
#include <string>
#include <boost/archive/binary_iarchive.hpp>

// Review of 2a44341b, finding 1. HelperBase::deserializeAnswer reads the fields one by one and stops at
// the first one it cannot read, leaving the fields before it set: a truncated "launched" reply then
// reads as success with port and PID 0, and a caller that only looks at whether a reply came at all
// takes an explicit failure (or garbage) for success. readComplete reads every field the reply must
// have and requires that nothing is left over; only kComplete is a reply the caller may act on.
namespace helper_answer {

enum class Read { kEmpty, kMalformed, kComplete };

template <typename... Args>
Read readComplete(const std::string &data, Args &...args)
{
    if (data.empty()) {
        return Read::kEmpty;  // no answer: the pipe was lost, or a restarted helper refused the command
    }
    try {
        std::istringstream iss(data, std::ios::binary);
        boost::archive::binary_iarchive archive(iss, boost::archive::no_header);
        if constexpr (sizeof...(Args) > 0) {
            (archive >> ... >> args);
        }
        return iss.rdbuf()->sgetc() == std::istringstream::traits_type::eof() ? Read::kComplete : Read::kMalformed;
    } catch (...) {
        return Read::kMalformed;
    }
}

} // namespace helper_answer
