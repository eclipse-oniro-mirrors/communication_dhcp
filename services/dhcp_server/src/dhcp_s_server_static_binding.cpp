/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "dhcp_s_server.h"
#include "dhcp_address_pool.h"
#include "dhcp_logger.h"

DEFINE_DHCPLOG_DHCP_LABEL("DhcpServerStaticBinding");

#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
int RequestServerStaticBinding(PDhcpServerContext ctx, uint8_t macAddr[DHCP_HWADDR_LENGTH], uint32_t *ipAddress)
{
    if (ctx == nullptr || ctx->instance == nullptr || ipAddress == nullptr) {
        DHCP_LOGE("dhcp server static binding parameter is null.");
        return RET_FAILED;
    }
    DhcpAddressPool *pool = GetServerAddressPool(ctx);
    if (pool == nullptr) {
        DHCP_LOGE("dhcp server address pool is null.");
        return RET_FAILED;
    }
    uint32_t assignedIp = RequestStaticAddress(pool, macAddr);
    if (!assignedIp) {
        DHCP_LOGE("request static binding no free address.");
        return RET_FAILED;
    }
    *ipAddress = assignedIp;
    return RET_SUCCESS;
}

int RemoveServerStaticBinding(PDhcpServerContext ctx, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    if (ctx == nullptr || ctx->instance == nullptr) {
        DHCP_LOGE("dhcp server static binding parameter is null.");
        return RET_FAILED;
    }
    DhcpAddressPool *pool = GetServerAddressPool(ctx);
    if (pool == nullptr) {
        DHCP_LOGE("dhcp server address pool is null.");
        return RET_FAILED;
    }
    return RemoveStaticBinding(pool, macAddr);
}
#endif
