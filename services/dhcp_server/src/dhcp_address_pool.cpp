/*
 * Copyright (C) 2021-2022 Huawei Device Co., Ltd.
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

#include "dhcp_address_pool.h"
#include <atomic>
#include <map>
#include <mutex>
#include <securec.h>
#include <stdint.h>
#include <cstdio>
#include <string.h>
#include "address_utils.h"
#include "common_util.h"
#include "dhcp_logger.h"
#include "dhcp_common_utils.h"

DEFINE_DHCPLOG_DHCP_LABEL("DhcpServerAddressPool");

#define DHCP_POOL_INIT_SIZE 10
#define DHCP_RELEASE_REMOVE_MODE 0
#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
#define DHCP_STATIC_LEASE_TIME 0x7FFFFFFF
#endif

static int g_releaseRemoveMode = DHCP_RELEASE_REMOVE_MODE;
static std::map<std::size_t, AddressBinding> g_bindingRecoders;
static std::mutex g_bindingMapMutex;
std::mutex g_leaseTableMutex;
static int g_distributeMode = 0;

#define HASH_DEFAULT_VALUE 5381
#define HASH_CAL_CODE_CAL 5
//Write a HASH FUNCTION FOR uint8_t macAddr[DHCP_HWADDR_LENGTH]
std::size_t macAddrHash(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::size_t hash = HASH_DEFAULT_VALUE;
    for (std::size_t i = 0; i < DHCP_HWADDR_LENGTH; ++i) {
        hash = ((hash << HASH_CAL_CODE_CAL) + hash) ^ static_cast<std::size_t>(macAddr[i]);
    }
    return hash;
}


AddressBinding *GetBindingByMac(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::size_t hash = macAddrHash(macAddr);
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(hash) > 0) {
        return &g_bindingRecoders[hash];
    }
    return nullptr;
}

AddressBinding *QueryBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH], PDhcpOptionList cliOptins)
{
    return GetBindingByMac(macAddr);
}

AddressBinding *AddNewBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH], PDhcpOptionList cliOptins)
{
    AddressBinding newBind = {0};
    newBind.bindingMode = BIND_MODE_DYNAMIC;
    newBind.bindingStatus = BIND_PENDING;
    if (memcpy_s(newBind.chaddr, DHCP_HWADDR_LENGTH, macAddr, DHCP_HWADDR_LENGTH) != EOK) {
        DHCP_LOGE("newBind chaddr memcpy_s failed!");
        return nullptr;
    }
    newBind.bindingTime = Tmspsec();
    newBind.pendingTime = Tmspsec();
    newBind.expireIn = newBind.bindingTime + DHCP_LEASE_TIME;
    newBind.leaseTime = DHCP_LEASE_TIME;
    {
        std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
        g_bindingRecoders[macAddrHash(macAddr)] = newBind;
    }
    return GetBindingByMac(macAddr);
}

int CheckIpAvailability(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH], uint32_t distIp)
{
    if (!pool) {
        DHCP_LOGE("pool pointer is null.");
        return DHCP_FALSE;
    }
    if (IsReserved(macAddr)) {
        DHCP_LOGW("client address(%s) is reserved address.", ParseLogMac(macAddr));
        return DHCP_FALSE;
    }
    AddressBinding *lease = GetLease(pool, distIp);
    if (lease) {
        int same = AddrEquels(lease->chaddr, macAddr, MAC_ADDR_LENGTH);
        if (distIp == pool->serverId || distIp == pool->gateway) {
            return DHCP_FALSE;
        }
        if (lease->bindingMode == BIND_MODE_STATIC && !same) {
            return DHCP_FALSE;
        }
        if (IsReservedIp(pool, distIp) && !same) {
            return DHCP_FALSE;
        }
        if (same) {
            lease->pendingTime = Tmspsec();
            lease->bindingTime = lease->pendingTime;
            return DHCP_TRUE;
        }
        if (IsExpire(lease)) {
            DHCP_LOGD("the binding recoder has expired.");
            lease->pendingTime = Tmspsec();
            lease->bindingTime = lease->pendingTime;
            RemoveBinding(lease->chaddr);
            if (memcpy_s(lease->chaddr, DHCP_HWADDR_LENGTH, macAddr, MAC_ADDR_LENGTH) != EOK) {
                DHCP_LOGD("failed to rewrite client address.");
            }
            return DHCP_TRUE;
        }
        return DHCP_FALSE;
    }
    return DHCP_TRUE;
}

int CheckRangeAvailability(
    DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH], uint32_t distIp, int *outOfRange)
{
    if (!pool || !pool->addressRange.beginAddress || !pool->addressRange.endAddress) {
        DHCP_LOGE("pool beginAddress or endAddress pointer is null.");
        return RET_ERROR;
    }
    if (!pool->netmask || IsEmptyHWAddr(macAddr)) {
        DHCP_LOGE("pool netmask empty hwaddr pointer is null.");
        return RET_ERROR;
    }
    uint32_t beginIp = pool->addressRange.beginAddress;
    uint32_t endIp = pool->addressRange.endAddress;
    if (IpInRange(distIp, beginIp, endIp, pool->netmask)) {
        DHCP_LOGD("distribution IP address");
        AddressBinding lease = {0};
        lease.pendingTime = Tmspsec();
        lease.bindingMode = BIND_PENDING;
        lease.ipAddress = distIp;
        lease.bindingTime = lease.pendingTime;
        lease.leaseTime = pool->leaseTime;
        if (memcpy_s(lease.chaddr, sizeof(lease.chaddr), macAddr, MAC_ADDR_LENGTH) != EOK) {
            DHCP_LOGE("failed to set lease chaddr fields");
            return RET_ERROR;
        }
        if (AddLease(pool, &lease) != RET_SUCCESS) {
            DHCP_LOGE("failed to add lease.");
            return RET_ERROR;
        }
        return RET_SUCCESS;
    }
    if (*outOfRange) {
        DHCP_LOGD("address is out of range");
        return RET_FAILED;
    } else {
        *outOfRange = 1;
    }
    return RET_FAILED;
}

uint32_t NextIpOffset(uint32_t netmask)
{
    uint32_t offset = 0;
    if (g_distributeMode && netmask) {
        uint32_t total = HostTotal(netmask);
        if (total) {
            offset = Tmspusec() % total;
        }
        DHCP_LOGD("next ip offset is: %u", offset);
    }
    return offset;
}

uint32_t AddressDistribute(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    if (!pool || !pool->addressRange.beginAddress || !pool->addressRange.endAddress) {
        return 0;
    }
    if (!pool->netmask || IsEmptyHWAddr(macAddr)) {
        return 0;
    }
    if (pool->distribution == 0) {
        pool->distribution = pool->addressRange.beginAddress;
    }
    uint32_t total = HostTotal(pool->netmask);
    uint32_t distIp = pool->distribution;
    if (!distIp || distIp < pool->addressRange.beginAddress) {
        distIp = pool->addressRange.beginAddress;
    }
    int distSucess = 0;
    int outOfRange = 0;
    for (uint32_t i = 0; i < total; i++) {
        uint32_t offset = 0;
        if (i == 0) {
            offset = NextIpOffset(pool->netmask);
        }
        distIp = NextIpAddress(distIp, pool->netmask, offset);
        if (!CheckIpAvailability(pool, macAddr, distIp)) {
            continue;
        }
        int ret = CheckRangeAvailability(pool, macAddr, distIp, &outOfRange);
        if (ret == RET_ERROR) {
            break;
        }
        if (ret == RET_SUCCESS) {
            distSucess = 1;
            break;
        }
    }
    if (!distSucess || !distIp) {
        return 0;
    }
    pool->distribution = distIp;
    return pool->distribution;
}

int InitAddressPool(DhcpAddressPool *pool, const char *ifname, PDhcpOptionList options)
{
    if (!pool) {
        DHCP_LOGD("address pool pointer is null.");
        return RET_ERROR;
    }
    if (memset_s(pool, sizeof(DhcpAddressPool), 0, sizeof(DhcpAddressPool)) != EOK) {
        DHCP_LOGD("failed to init dhcp pool.");
        return RET_ERROR;
    }
    if (memset_s(pool->ifname, IFACE_NAME_SIZE, '\0', IFACE_NAME_SIZE) != EOK) {
        DHCP_LOGD("failed to reset interface name.");
        return RET_ERROR;
    }
    if (strncpy_s(pool->ifname, IFACE_NAME_SIZE, ifname, strlen(ifname)) != EOK) {
        DHCP_LOGD("failed to set interface name.");
        return RET_ERROR;
    }
    if (InitOptionList(&pool->fixedOptions) != RET_SUCCESS) {
        DHCP_LOGD("failed to init options field for dhcp pool.");
        return RET_FAILED;
    }
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    g_bindingRecoders.clear();

    pool->distribue = AddressDistribute;
    pool->binding = QueryBinding;
    pool->newBinding = AddNewBinding;
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    pool->leaseTable.clear();
    return RET_SUCCESS;
}

void FreeAddressPool(DhcpAddressPool *pool)
{
    if (!pool) {
        return;
    }

    if (pool->fixedOptions.size > 0) {
        ClearOptions(&pool->fixedOptions);
    }

    if (pool) {
        std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
        pool->leaseTable.clear();
    }

    if (pool && HasInitialized(&pool->fixedOptions)) {
        FreeOptionList(&pool->fixedOptions);
    }
}

int IsReserved(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(macAddrHash(macAddr)) > 0) {
        AddressBinding *binding = &g_bindingRecoders[macAddrHash(macAddr)];
        if (binding && binding->bindingMode == BIND_MODE_RESERVED) {
            return DHCP_TRUE;
        }
    }
    return DHCP_FALSE;
}

int IsReservedIp(DhcpAddressPool *pool, uint32_t ipAddress)
{
    if (!pool) {
        return DHCP_FALSE;
    }
    if (!ipAddress) {
        return DHCP_FALSE;
    }
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    if (pool->leaseTable.count(ipAddress) >0) {
        AddressBinding *lease = &pool->leaseTable[ipAddress];
        if (lease && lease->bindingMode == BIND_MODE_RESERVED) {
            return DHCP_TRUE;
        }
    }
    return DHCP_FALSE;
}

int AddBinding(AddressBinding *binding)
{
    if (!binding) {
        DHCP_LOGE("binding pointer is null.");
        return RET_ERROR;
    }
    if (IsEmptyHWAddr(binding->chaddr)) {
        DHCP_LOGE("binding address is empty.");
        return RET_ERROR;
    }
    if (!binding->ipAddress) {
        DHCP_LOGE("binding ip is empty.");
        return RET_ERROR;
    }
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(macAddrHash(binding->chaddr)) > 0) {
        DHCP_LOGW("binding recoder exist.");
        return RET_FAILED;
    }
    g_bindingRecoders[macAddrHash(binding->chaddr)] = *binding;
    return RET_SUCCESS;
}

int AddReservedBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    AddressBinding *binding = GetBindingByMac(macAddr);
    if (binding) {
        binding->bindingMode = BIND_MODE_RESERVED;
    } else {
        AddressBinding bind = {0};
        bind.bindingMode = BIND_MODE_RESERVED;
        bind.bindingTime = Tmspsec();
        bind.pendingTime = bind.bindingTime;
        std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
        g_bindingRecoders[macAddrHash(macAddr)] = bind;
    }
    return RET_SUCCESS;
}

int RemoveBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(macAddrHash(macAddr)) > 0) {
        g_bindingRecoders.erase(macAddrHash(macAddr));
        return RET_SUCCESS;
    }
    return RET_FAILED;
}

int RemoveReservedBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(macAddrHash(macAddr)) > 0) {
        AddressBinding *binding = &g_bindingRecoders[macAddrHash(macAddr)];
        if (binding && binding->bindingMode == BIND_MODE_RESERVED) {
            g_bindingRecoders.erase(macAddrHash(macAddr));
            return RET_SUCCESS;
        }
    }
    DHCP_LOGW("binding mode is not 'BIND_MODE_RESERVED'.");
    return RET_FAILED;
}

int ReleaseBinding(uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::lock_guard<std::mutex> autoLock(g_bindingMapMutex);
    if (g_bindingRecoders.count(macAddrHash(macAddr)) > 0) {
        if (g_releaseRemoveMode) {
            g_bindingRecoders.erase(macAddrHash(macAddr));
            return RET_SUCCESS;
        }
        AddressBinding *binding = &g_bindingRecoders[macAddrHash(macAddr)];
        if (binding) {
            binding->bindingStatus = BIND_RELEASED;
            return RET_SUCCESS;
        }
    }
    return RET_FAILED;
}

int AddLease(DhcpAddressPool *pool, AddressBinding *lease)
{
    if (!pool) {
        DHCP_LOGE("add lease pool pointer is null.");
        return RET_ERROR;
    }

    if (!lease || !lease->ipAddress || IsEmptyHWAddr(lease->chaddr)) {
        DHCP_LOGE("add lease pool ipAddress or chaddr pointer is null.");
        return RET_ERROR;
    }
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    if (pool->leaseTable.count(lease->ipAddress) > 0) {
        DHCP_LOGI("update lease info.");
        pool->leaseTable[lease->ipAddress] = *lease;
        return RET_SUCCESS;
    } else {
        DHCP_LOGI("insert lease info.");
        pool->leaseTable[lease->ipAddress] = *lease;
        return RET_SUCCESS;
    }
}

AddressBinding *GetLease(DhcpAddressPool *pool, uint32_t ipAddress)
{
    if (!ipAddress) {
        DHCP_LOGE("get lease ipAddress pointer is null.");
        return nullptr;
    }
    if (!pool) {
        DHCP_LOGE("get lease pool pointer is null.");
        return nullptr;
    }
    uint32_t ipAddr = ipAddress;
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    if (pool->leaseTable.count(ipAddr) > 0) {
        return &pool->leaseTable[ipAddr];
    }
    DHCP_LOGE("get lease address binding pointer is null.");
    return nullptr;
}

int UpdateLease(DhcpAddressPool *pool, AddressBinding *lease)
{
    if (!pool) {
        DHCP_LOGE("update lease pool pointer is null.");
        return RET_ERROR;
    }

    if (!lease || !lease->ipAddress || IsEmptyHWAddr(lease->chaddr)) {
        DHCP_LOGE("update lease pool ipAddress or chaddr pointer is null.");
        return RET_ERROR;
    }
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    if (pool->leaseTable.count(lease->ipAddress) > 0) {
        pool->leaseTable[lease->ipAddress] = *lease;
        return RET_SUCCESS;
    }
    DHCP_LOGE("update lease address binding pointer is null.");
    return RET_FAILED;
}

int RemoveLease(DhcpAddressPool *pool, AddressBinding *lease)
{
    if (!pool) {
        DHCP_LOGE("remove lease pool pointer is null.");
        return RET_ERROR;
    }

    if (!lease || !lease->ipAddress || IsEmptyHWAddr(lease->chaddr)) {
        DHCP_LOGE("remove lease pool ipAddress or chaddr pointer is null.");
        return RET_ERROR;
    }

    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    if (pool->leaseTable.count(lease->ipAddress) > 0) {
        pool->leaseTable.erase(lease->ipAddress);
        return RET_SUCCESS;
    }
    DHCP_LOGE("remove lease address binding pointer is null.");
    return RET_FAILED;
}

int LoadBindingRecoders(DhcpAddressPool *pool)
{
    if (pool == nullptr) {
        DHCP_LOGE("loadbinding recorder pool pointer is null.");
        return RET_FAILED;
    }
    char filePath[DHCP_LEASE_FILE_LENGTH] = {0};
    if (snprintf_s(filePath, sizeof(filePath), sizeof(filePath) - 1, "%s.%s", DHCPD_LEASE_FILE, pool->ifname) < 0) {
        DHCP_LOGE("Failed to get dhcp lease file path!");
        return RET_FAILED;
    }
    if (!OHOS::DHCP::IsValidPath(filePath)) {
        DHCP_LOGE("invalid path:%{public}s", filePath);
        return RET_FAILED;
    }
    FILE *fp = fopen(filePath, "r");
    if (fp == nullptr) {
        return RET_FAILED;
    }
    uint32_t beginIp = pool->addressRange.beginAddress;
    uint32_t endIp = pool->addressRange.endAddress;
    uint32_t netmask = pool->netmask;
    char line[DHCP_FILE_LINE_LENGTH] = {0};
    while (fgets(line, DHCP_FILE_LINE_LENGTH, fp) != nullptr) {
        TrimString(line);
        if (line[0] == '\0') { /* skip empty line */
            continue;
        }
        AddressBinding bind = {0};
        if (ParseAddressBinding(&bind, line) != 0) {
            continue;
        }
#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
        /* Static bindings are session scoped and are never persisted. */
        if (bind.bindingMode == BIND_MODE_STATIC) {
            continue;
        }
#endif
        if (IpInRange(bind.ipAddress, beginIp, endIp, netmask)) {
            std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
            pool->leaseTable[bind.ipAddress] = bind;
        }
    }

    if (fclose(fp) != 0) {
        DHCP_LOGE("LoadBindingRecoders fclose fp failed!");
    }
    return RET_SUCCESS;
}

int SaveBindingRecoders(const DhcpAddressPool *pool, int force)
{
    if (pool == nullptr) {
        DHCP_LOGE("Save binding record, pool is null");
        return RET_FAILED;
    }
    static uint64_t lastTime = 0;
    uint64_t currTime = Tmspsec();
    if (force == 0 && currTime < lastTime + DHCP_REFRESH_LEASE_FILE_INTERVAL) {
        DHCP_LOGE("Save binding record, time interval is not satisfied.");
        return RET_WAIT_SAVE;
    }
    char filePath[DHCP_LEASE_FILE_LENGTH] = {0};
    if (snprintf_s(filePath, sizeof(filePath), sizeof(filePath) - 1, "%s.%s", DHCPD_LEASE_FILE, pool->ifname) < 0) {
        DHCP_LOGE("Failed to set dhcp lease file path!");
        return RET_FAILED;
    }
    char line[DHCP_FILE_LINE_LENGTH] = {0};
    if (!OHOS::DHCP::IsValidPath(filePath)) {
        DHCP_LOGE("invalid path:%{public}s", filePath);
        return RET_FAILED;
    }

    FILE *fp = fopen(filePath, "w");
    if (fp == nullptr) {
        DHCP_LOGE("Save binding records %{private}s failed: %{public}d", filePath, errno);
        return RET_FAILED;
    }
    {
        std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
        for (auto index: pool->leaseTable) {
            AddressBinding *binding = &index.second;
#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
            /* Static bindings are session scoped and are never persisted. */
            if (binding->bindingMode == BIND_MODE_STATIC) {
                continue;
            }
#endif
            if (binding && WriteAddressBinding(binding, line, sizeof(line)) != RET_SUCCESS) {
                DHCP_LOGE("Failed to convert binding info to string");
            } else {
                fprintf(fp, "%s\n", line);
            }
        }
    }

    if (fclose(fp) != 0) {
        DHCP_LOGE("SaveBindingRecoders fclose fp failed!");
    }
    lastTime = currTime;
    return RET_SUCCESS;
}

void SetDistributeMode(int mode)
{
    g_distributeMode = mode;
}
int GetDistributeMode(void)
{
    return g_distributeMode;
}

int DeleteMacInLease(DhcpAddressPool *pool, AddressBinding *lease)
{
    if ((pool == nullptr) || (lease == nullptr)) {
        DHCP_LOGE("DeleteMacInLease pointer is null.");
        return RET_ERROR;
    }
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    for (auto it = pool->leaseTable.begin(); it != pool->leaseTable.end();) {
        AddressBinding *binding = &(it->second);
        if (binding && AddrEquels(binding->chaddr, lease->chaddr, MAC_ADDR_LENGTH)) {
            it = pool->leaseTable.erase(it);
        } else {
            ++it;
        }
    }
    return RET_SUCCESS;
}

#ifdef FEATURE_STATIC_IP_RESERVATION_ENABLE
namespace {
/* 调用方需持 g_dhcpConfigMutex：上限检查与分配须在同一临界区，否则会 TOCTOU；内部锁均顺序获取 */
constexpr uint32_t MAX_STATIC_BINDING_NUM = 32;
/* 分配扫描起点提示，弱序读写即可 */
std::atomic<uint32_t> g_staticBindingStart{0};

bool IsStaticBindingFull(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    if (!pool || !macAddr) {
        return true;
    }
    std::lock_guard<std::mutex> bindingLock(g_bindingMapMutex);
    uint32_t staticNum = 0;
    for (const auto &item : g_bindingRecoders) {
        if (item.second.bindingMode != BIND_MODE_STATIC) {
            continue;
        }
        ++staticNum;
        if (AddrEquels(item.second.chaddr, macAddr, MAC_ADDR_LENGTH) != 0) {
            return false;
        }
    }
    return staticNum >= MAX_STATIC_BINDING_NUM;
}

bool GetStaticBindingSnapshot(uint8_t macAddr[DHCP_HWADDR_LENGTH], AddressBinding &binding)
{
    std::lock_guard<std::mutex> bindingLock(g_bindingMapMutex);
    auto iter = g_bindingRecoders.find(macAddrHash(macAddr));
    if (iter == g_bindingRecoders.end()) {
        return false;
    }
    binding = iter->second;
    return true;
}

uint32_t GetLeaseIpByMac(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
    for (auto &item : pool->leaseTable) {
        if (item.first && AddrEquels(item.second.chaddr, macAddr, MAC_ADDR_LENGTH) != 0) {
            return item.first;
        }
    }
    return 0;
}
}  // namespace

static int CheckStaticBindingParam(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH],
    uint32_t ipAddress, bool checkLimit)
{
    if (!pool || !macAddr) {
        DHCP_LOGE("static binding pool or macAddr pointer is null.");
        return RET_ERROR;
    }
    if (IsEmptyHWAddr(macAddr) || !ipAddress) {
        DHCP_LOGE("static binding macAddr or ipAddress is empty.");
        return RET_ERROR;
    }
    if (checkLimit && IsStaticBindingFull(pool, macAddr)) {
        DHCP_LOGE("static binding num over limit.");
        return RET_FAILED;
    }
    if (!IpInRange(ipAddress, pool->addressRange.beginAddress, pool->addressRange.endAddress, pool->netmask)) {
        DHCP_LOGE("static binding ipAddress is out of range.");
        return RET_FAILED;
    }
    if (ipAddress == pool->serverId || ipAddress == pool->gateway) {
        DHCP_LOGE("static binding ipAddress conflicts with server or gateway.");
        return RET_FAILED;
    }
    return RET_SUCCESS;
}

static int InitStaticBinding(AddressBinding &bind, uint8_t macAddr[DHCP_HWADDR_LENGTH], uint32_t ipAddress)
{
    if (memcpy_s(bind.chaddr, sizeof(bind.chaddr), macAddr, MAC_ADDR_LENGTH) != EOK) {
        DHCP_LOGE("static binding chaddr memcpy_s failed!");
        return RET_FAILED;
    }
    bind.ipAddress = ipAddress;
    bind.bindingMode = BIND_MODE_STATIC;
    bind.bindingStatus = BIND_ASSOCIATED;
    bind.bindingTime = Tmspsec();
    bind.pendingTime = bind.bindingTime;
    bind.leaseTime = DHCP_STATIC_LEASE_TIME;
    bind.expireIn = bind.bindingTime + DHCP_STATIC_LEASE_TIME;
    return RET_SUCCESS;
}

static int InsertStaticBinding(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH],
    const AddressBinding &bind)
{
    {
        std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
        auto iter = pool->leaseTable.find(bind.ipAddress);
        if (iter != pool->leaseTable.end() &&
            AddrEquels(iter->second.chaddr, macAddr, MAC_ADDR_LENGTH) == 0) {
            DHCP_LOGD("static binding ipAddress is already in use.");
            return RET_FAILED;
        }
        /* One mac keeps one lease: drop stale leases left by its previous bindings. */
        for (auto it = pool->leaseTable.begin(); it != pool->leaseTable.end();) {
            if (it->first != bind.ipAddress && AddrEquels(it->second.chaddr, macAddr, MAC_ADDR_LENGTH) != 0) {
                it = pool->leaseTable.erase(it);
            } else {
                ++it;
            }
        }
        pool->leaseTable[bind.ipAddress] = bind;
    }
    {
        std::lock_guard<std::mutex> bindingLock(g_bindingMapMutex);
        g_bindingRecoders[macAddrHash(macAddr)] = bind;
    }
    return RET_SUCCESS;
}

static int AddStaticBindingInternal(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH],
    uint32_t ipAddress, bool checkLimit)
{
    int ret = CheckStaticBindingParam(pool, macAddr, ipAddress, checkLimit);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    AddressBinding bind = {0};
    ret = InitStaticBinding(bind, macAddr, ipAddress);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    return InsertStaticBinding(pool, macAddr, bind);
}

int AddStaticBinding(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH], uint32_t ipAddress)
{
    return AddStaticBindingInternal(pool, macAddr, ipAddress, true);
}

/*
 * 纯内存挑选：调用方已持 g_dhcpConfigMutex，snapshot 是锁内拷出的租约快照。
 * 判定条件与 InsertStaticBinding 保持一致，尤其是「同一 MAC 的旧租约允许复用」。
 */
static uint32_t PickStaticCandidate(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH],
    std::map<uint32_t, AddressBinding> &snapshot, uint32_t beginIp, uint32_t endIp)
{
    uint32_t networkIp = NetworkAddress(beginIp, pool->netmask);
    uint32_t broadcastIp = BroadCastAddress(beginIp, pool->netmask);
    uint64_t startIp = g_staticBindingStart.load(std::memory_order_relaxed);
    if (startIp < beginIp || startIp > endIp) {
        startIp = beginIp;
    }
    uint64_t total = static_cast<uint64_t>(endIp) - beginIp + 1;
    for (uint64_t offset = 0; offset < total; ++offset) {
        uint64_t candidate = startIp + offset;
        if (candidate > endIp) {
            candidate = static_cast<uint64_t>(beginIp) + (candidate - endIp - 1);
        }
        uint32_t ipAddress = static_cast<uint32_t>(candidate);
        if (ipAddress == 0 || ipAddress == networkIp || ipAddress == broadcastIp ||
            ipAddress == pool->serverId || ipAddress == pool->gateway) {
            continue;
        }
        auto iter = snapshot.find(ipAddress);
        /* 被其它设备占用才跳过，自己的旧租约可复用 */
        if (iter != snapshot.end() && AddrEquels(iter->second.chaddr, macAddr, MAC_ADDR_LENGTH) == 0) {
            continue;
        }
        return ipAddress;
    }
    return 0;
}

static uint32_t AllocateStaticAddress(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    uint32_t beginIp = pool->addressRange.beginAddress;
    uint32_t endIp = pool->addressRange.endAddress;
    if (beginIp == 0 || endIp < beginIp) {
        DHCP_LOGE("request static address invalid pool range.");
        return 0;
    }
    constexpr int MAX_ALLOCATE_RETRY = 3;
    for (int attempt = 0; attempt < MAX_ALLOCATE_RETRY; ++attempt) {
        std::map<uint32_t, AddressBinding> snapshot;
        {
            /* 整个扫描只在这里取一次租约锁 */
            std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
            snapshot = pool->leaseTable;
        }
        uint32_t picked = PickStaticCandidate(pool, macAddr, snapshot, beginIp, endIp);
        if (picked == 0) {
            break;
        }
        if (AddStaticBindingInternal(pool, macAddr, picked, false) == RET_SUCCESS) {
            g_staticBindingStart.store((picked == endIp) ? beginIp : picked + 1,
                std::memory_order_relaxed);
            DHCP_LOGI("request static address allocated from pool range.");
            return picked;
        }
        /* 快照后被并发占用，换快照重试 */
        DHCP_LOGW("static address %{public}u taken after snapshot, retry", picked);
    }
    DHCP_LOGI("request static address no free address.");
    return 0;
}

uint32_t RequestStaticAddress(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    if (!pool || !macAddr) {
        DHCP_LOGE("request static address pool or macAddr pointer is null.");
        return 0;
    }
    if (IsEmptyHWAddr(macAddr)) {
        DHCP_LOGE("request static address macAddr is empty.");
        return 0;
    }
    if (IsStaticBindingFull(pool, macAddr)) {
        DHCP_LOGE("request static address, static binding num over limit.");
        return 0;
    }

    AddressBinding binding = {0};
    /* 哈希可能碰撞，复用前核对地址 */
    if (GetStaticBindingSnapshot(macAddr, binding) && binding.ipAddress &&
        AddrEquels(binding.chaddr, macAddr, MAC_ADDR_LENGTH) != 0) {
        uint32_t reuseIp = binding.ipAddress;
        if (AddStaticBindingInternal(pool, macAddr, reuseIp, false) == RET_SUCCESS) {
            DHCP_LOGI("request static address reused from binding record.");
            return reuseIp;
        }
    }
    uint32_t leaseIp = GetLeaseIpByMac(pool, macAddr);
    if (leaseIp && AddStaticBindingInternal(pool, macAddr, leaseIp, false) == RET_SUCCESS) {
        DHCP_LOGI("request static address reused from lease record.");
        return leaseIp;
    }
    return AllocateStaticAddress(pool, macAddr);
}

int RemoveStaticBinding(DhcpAddressPool *pool, uint8_t macAddr[DHCP_HWADDR_LENGTH])
{
    /* Remove only the server-side binding; the peer may keep using the address. */
    if (!pool || !macAddr) {
        DHCP_LOGE("static binding pool or macAddr pointer is null.");
        return RET_ERROR;
    }
    if (IsEmptyHWAddr(macAddr)) {
        DHCP_LOGE("remove static binding macAddr is empty.");
        return RET_ERROR;
    }
    bool removed = false;
    {
        std::lock_guard<std::mutex> leaseLock(g_leaseTableMutex);
        for (auto it = pool->leaseTable.begin(); it != pool->leaseTable.end();) {
            if (AddrEquels(it->second.chaddr, macAddr, MAC_ADDR_LENGTH) == 0 ||
                it->second.bindingMode != BIND_MODE_STATIC) {
                ++it;
                continue;
            }
            it = pool->leaseTable.erase(it);
            removed = true;
        }
    }
    {
        std::lock_guard<std::mutex> bindingLock(g_bindingMapMutex);
        auto iter = g_bindingRecoders.find(macAddrHash(macAddr));
        if (iter != g_bindingRecoders.end() && iter->second.bindingMode == BIND_MODE_STATIC &&
            AddrEquels(iter->second.chaddr, macAddr, MAC_ADDR_LENGTH) != 0) {
            g_bindingRecoders.erase(iter);
            removed = true;
        }
    }
    if (!removed) {
        DHCP_LOGW("no static binding found to remove.");
        return RET_FAILED;
    }
    return RET_SUCCESS;
}
#endif
