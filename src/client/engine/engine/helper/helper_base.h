#pragma once

#include "ihelperbackend.h"
#include <sstream>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/serialization/vector.hpp>
#include "../../../../helper/common/helper_commands.h"
#include <spdlog/spdlog.h>

class HelperBase
{
public:
    // Take ownership of the backend
    explicit HelperBase(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger) : backend_(std::move(backend)), logger_(logger) {}
    virtual ~HelperBase() {}

    IHelperBackend *backend() { return backend_.get(); }

protected:

    // Serialize all args with boost
    template<typename... Args>
    static std::string serializeCommandPars(const Args&... args)
    {
        std::ostringstream oss(std::ios::binary);
        boost::archive::binary_oarchive archive(oss, boost::archive::no_header);
        if constexpr (sizeof...(Args) > 0) {
            (archive << ... << args);
        }
        return oss.str();
    }

    // Serialize all args with boost and send a command
    template<typename... Args>
    std::string sendCommand(HelperCommand cmdId, const Args&... args)
    {
        return sendSerialized(cmdId, serializeCommandPars(args...));
    }
    // Not sent if isCancelled() is true immediately before it would be (IHelperBackend::sendCmdUnlessCancelled).
    template<typename... Args>
    std::string sendCommandUnlessCancelled(HelperCommand cmdId, const std::function<bool()> &isCancelled, bool &outIsCancelled,
                                           const Args&... args)
    {
        return backend_->sendCmdUnlessCancelled((int)cmdId, serializeCommandPars(args...), isCancelled, outIsCancelled);
    }
    std::string sendSerialized(HelperCommand cmdId, const std::string &pars)
    {
        return backend_->sendCmd((int)cmdId, pars);
    }

    // Deserialize returned parameters. false: empty or malformed (args may be partly set).
    template<typename... Args>
    bool deserializeAnswer(const std::string &data, Args&... args)
    {
        if (data.empty()) {
            logger_->error("HelperBase::deserializeAnswer error: data is empty");
            return false;
        }
        try {
            std::istringstream iss(data, std::ios::binary);
            boost::archive::binary_iarchive archive(iss, boost::archive::no_header);
            if constexpr (sizeof...(Args) > 0) {
                (archive >> ... >> args);
            }
            return true;
        } catch(const std::exception & ex) {

            logger_->error("HelperBase::deserializeAnswer exception: {}", ex.what());
            return false;
        }
    }

private:
    std::unique_ptr<IHelperBackend> backend_;
    spdlog::logger *logger_;
};
