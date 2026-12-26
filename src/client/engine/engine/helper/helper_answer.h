#pragma once

#include <cstddef>
#include <sstream>
#include <stdexcept>
#include <string>
#include <boost/archive/binary_iarchive.hpp>

// Review of 2a44341b, finding 1. HelperBase::deserializeAnswer reads the fields one by one and stops at
// the first one it cannot read, leaving the fields before it set: a truncated "launched" reply then
// reads as success with port and PID 0, and a caller that only looks at whether a reply came at all
// takes an explicit failure (or garbage) for success. readComplete reads every field the reply must
// have and requires that nothing is left over; only kComplete is a reply the caller may act on.
namespace helper_answer {

enum class Read { kEmpty, kMalformed, kComplete };

// Boost's binary archive writes a string as its length (std::size_t) and its characters, and reads it back by
// allocating whatever length it finds. The length is checked against what the reply still holds first, so a
// damaged one is a malformed reply, not an allocation of gigabytes.
template <typename Char>
void readField(boost::archive::binary_iarchive &archive, std::istringstream &iss, std::basic_string<Char> &value)
{
    std::size_t length = 0;
    archive >> length;
    const auto left = iss.rdbuf()->in_avail();
    if (left < 0 || length > static_cast<std::size_t>(left) / sizeof(Char)) {
        throw std::length_error("string longer than the reply");
    }
    value.resize(length);
    if (length > 0) {
        archive.load_binary(&value[0], length * sizeof(Char));
    }
}

template <typename T>
void readField(boost::archive::binary_iarchive &archive, std::istringstream & /*iss*/, T &value)
{
    archive >> value;
}

template <typename... Args>
Read readComplete(const std::string &data, Args &...args)
{
    if (data.empty()) {
        return Read::kEmpty;  // no answer: the pipe was lost, or a restarted helper refused the command
    }
    try {
        std::istringstream iss(data, std::ios::binary);
        boost::archive::binary_iarchive archive(iss, boost::archive::no_header);
        (readField(archive, iss, args), ...);
        return iss.rdbuf()->sgetc() == std::istringstream::traits_type::eof() ? Read::kComplete : Read::kMalformed;
    } catch (...) {
        return Read::kMalformed;
    }
}

} // namespace helper_answer
