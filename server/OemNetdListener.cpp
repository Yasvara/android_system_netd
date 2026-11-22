/**
 * Copyright (c) 2019, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "OemNetd"

#include "OemNetdListener.h"

#include <binder/IPCThreadState.h>
#include <private/android_filesystem_config.h>

#include "SaringController.h"

namespace com {
namespace android {
namespace internal {
namespace net {

::android::sp<::android::IBinder> OemNetdListener::getListener() {
    // Thread-safe initialization.
    static ::android::sp<OemNetdListener> listener = ::android::sp<OemNetdListener>::make();
    static ::android::sp<::android::IBinder> sIBinder = ::android::IInterface::asBinder(listener);
    return sIBinder;
}

::android::binder::Status OemNetdListener::isAlive(bool* alive) {
    *alive = true;
    return ::android::binder::Status::ok();
}

::android::binder::Status OemNetdListener::registerOemUnsolicitedEventListener(
        const ::android::sp<IOemNetdUnsolicitedEventListener>& listener) {
    registerOemUnsolicitedEventListenerInternal(listener);
    listener->onRegistered();
    return ::android::binder::Status::ok();
}

namespace {

::android::binder::Status systemOnly() {
    const uid_t uid = ::android::IPCThreadState::self()->getCallingUid();
    if (uid == AID_SYSTEM || uid == AID_ROOT) return ::android::binder::Status::ok();
    return ::android::binder::Status::fromExceptionCode(::android::binder::Status::EX_SECURITY);
}

::android::binder::Status failed() {
    return ::android::binder::Status::fromExceptionCode(
            ::android::binder::Status::EX_ILLEGAL_STATE);
}

}  // namespace

::android::binder::Status OemNetdListener::saringBegin() {
    if (auto s = systemOnly(); !s.isOk()) return s;
    return ::android::net::saring::begin() ? ::android::binder::Status::ok() : failed();
}

::android::binder::Status OemNetdListener::saringAppend(const std::vector<uint8_t>& chunk) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    return ::android::net::saring::append(chunk) ? ::android::binder::Status::ok() : failed();
}

::android::binder::Status OemNetdListener::saringCommit(int64_t* names) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    *names = ::android::net::saring::commit();
    return ::android::binder::Status::ok();
}

::android::binder::Status OemNetdListener::saringConfigure(
        bool enabled, const std::vector<int32_t>& exemptAppIds, int32_t pauseSeconds) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    ::android::net::saring::configure(enabled, exemptAppIds, pauseSeconds);
    return ::android::binder::Status::ok();
}

::android::binder::Status OemNetdListener::saringSetOptions(
        int32_t dnsMode, int32_t safesearch, const std::vector<int32_t>& blockedAppIds) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    ::android::net::saring::setOptions(dnsMode, safesearch, blockedAppIds);
    return ::android::binder::Status::ok();
}

::android::binder::Status OemNetdListener::saringStats(std::vector<int64_t>* stats) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    *stats = ::android::net::saring::stats();
    return ::android::binder::Status::ok();
}

::android::binder::Status OemNetdListener::saringLog(bool clear, std::vector<std::string>* log) {
    if (auto s = systemOnly(); !s.isOk()) return s;
    *log = ::android::net::saring::log(clear);
    return ::android::binder::Status::ok();
}

void OemNetdListener::registerOemUnsolicitedEventListenerInternal(
        const ::android::sp<IOemNetdUnsolicitedEventListener>& listener) {
    std::lock_guard lock(mOemUnsolicitedMutex);

    // Create the death listener.
    class DeathRecipient : public ::android::IBinder::DeathRecipient {
      public:
        DeathRecipient(OemNetdListener* oemNetdListener,
                       ::android::sp<IOemNetdUnsolicitedEventListener> listener)
            : mOemNetdListener(oemNetdListener), mListener(std::move(listener)) {}
        ~DeathRecipient() override = default;
        void binderDied(const ::android::wp<::android::IBinder>& /* who */) override {
            mOemNetdListener->unregisterOemUnsolicitedEventListenerInternal(mListener);
        }

      private:
        OemNetdListener* mOemNetdListener;
        ::android::sp<IOemNetdUnsolicitedEventListener> mListener;
    };
    ::android::sp<::android::IBinder::DeathRecipient> deathRecipient =
            new DeathRecipient(this, listener);

    ::android::IInterface::asBinder(listener)->linkToDeath(deathRecipient);

    mOemUnsolListenerMap.insert({listener, deathRecipient});
}

void OemNetdListener::unregisterOemUnsolicitedEventListenerInternal(
        const ::android::sp<IOemNetdUnsolicitedEventListener>& listener) {
    std::lock_guard lock(mOemUnsolicitedMutex);
    mOemUnsolListenerMap.erase(listener);
}

}  // namespace net
}  // namespace internal
}  // namespace android
}  // namespace com
