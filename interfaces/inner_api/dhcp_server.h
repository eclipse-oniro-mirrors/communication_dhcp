/*
 * Copyright (C) 2021-2023 Huawei Device Co., Ltd.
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
#ifndef OHOS_DHCP_SERVER_H
#define OHOS_DHCP_SERVER_H

#include "i_dhcp_server_callback.h"
#include "dhcp_errcode.h"

namespace OHOS {
namespace DHCP {
class DhcpServer {
public:
    static std::shared_ptr<DhcpServer> GetInstance(int systemAbilityId);
    virtual ~DhcpServer();
#ifdef OHOS_ARCH_LITE
    virtual ErrCode RegisterDhcpServerCallBack(const std::string& ifname,
    const std::shared_ptr<IDhcpServerCallBack> &callback) = 0;
#else
    virtual ErrCode RegisterDhcpServerCallBack(const std::string& ifname,
    const sptr<IDhcpServerCallBack> &callback) = 0;
#endif
    virtual ErrCode StartDhcpServer(const std::string& ifname) = 0;
    virtual ErrCode StopDhcpServer(const std::string& ifname) = 0;
    virtual ErrCode PutDhcpRange(const std::string& tagName, const DhcpRange& range) = 0;
    virtual ErrCode RemoveDhcpRange(const std::string& tagName, const DhcpRange& range) = 0;
    virtual ErrCode RemoveAllDhcpRange(const std::string& tagName) = 0;
    virtual ErrCode SetDhcpRange(const std::string& ifname, const DhcpRange& range) = 0;
    virtual ErrCode SetDhcpName(const std::string& ifname, const std::string& tagName) = 0;
    virtual ErrCode GetDhcpClientInfos(const std::string& ifname, std::vector<std::string>& dhcpClientInfo) = 0;
    virtual ErrCode UpdateLeasesTime(const std::string& leaseTime) = 0;
    virtual ErrCode StopServerSa(void) = 0;

#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
    /**
     * @Description : Put a static ip binding for the given mac on the interface. The ip is
     * assigned by dhcp server: the existing binding of the mac is reused, otherwise its
     * current lease ip, otherwise a free address in the pool range.
     *
     * @param ifname - interface name the dhcp server runs on.
     * @param macAddr - device mac address to bind.
     * @param ipAddr - output, the assigned binding ip address.
     * @return : success - DHCP_E_SUCCESS, failed - others.
     */
    virtual ErrCode PutStaticBinding(const std::string& ifname, const std::string& macAddr,
        std::string& ipAddr) = 0;
    /**
     * @Description : Remove the static binding of the given mac on the interface, the bound
     * ip and its lease are released for reuse. Only static bindings are removed.
     *
     * @note Only the server-side binding is removed. The peer may keep using
     *       the address; callers must handle ARP/firewall if an immediate
     *       disconnection is required.
     * @param ifname - interface name the dhcp server runs on.
     * @param macAddr - device mac address to unbind.
     * @return : success - DHCP_E_SUCCESS, failed - others.
     */
    virtual ErrCode RemoveStaticBinding(const std::string& ifname, const std::string& macAddr) = 0;
#endif
};
}  // namespace DHCP
}  // namespace OHOS
#endif
