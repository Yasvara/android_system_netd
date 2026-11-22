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

package com.android.internal.net;

import com.android.internal.net.IOemNetdUnsolicitedEventListener;

/** @hide */
interface IOemNetd {
   /**
    * Returns true if the service is responding.
    */
    boolean isAlive();

   /**
    * Register oem unsolicited event listener
    *
    * @param listener oem unsolicited event listener to register
    */
    void registerOemUnsolicitedEventListener(IOemNetdUnsolicitedEventListener listener);

    /**
     * Name filtering. A new table is sent as begin, appends and commit, which returns the
     * number of names now in use or -1 when the table was refused.
     */
    void saringBegin();
    void saringAppend(in byte[] chunk);
    long saringCommit();
    void saringConfigure(boolean enabled, in int[] exemptAppIds, int pauseSeconds);
    /** Encrypted upstream mode (0=System, 1=Cloudflare, 2=Google), SafeSearch (0=Off, 1=Strict), blocked telemetry appIds. */
    void saringSetOptions(int dnsMode, int safesearch, in int[] blockedAppIds);
    /** Lookups checked, lookups refused, names, table creation time, cache hits, poison blocked. */
    long[] saringStats();
    /** "time\tuid\tcount\tname" per refused name, oldest first. */
    @utf8InCpp String[] saringLog(boolean clear);
}
