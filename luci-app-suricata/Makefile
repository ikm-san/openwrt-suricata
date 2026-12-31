# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_VERSION:=0.2.5
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-only

LUCI_TITLE:=LuCI support for selected-rule Suricata IPS
LUCI_DEPENDS:=+luci-base +suricata-ips +rpcd-mod-ucode +ucode-mod-fs +ubus
LUCI_PKGARCH:=all
LUCI_DESCRIPTION:=Lightweight status, recent security events and UCI controls for the supervised Suricata IPS service. Manual updates use the existing validated update path. Installing the interface does not enable inspection or change the rule policy.

# This project is a separate OpenWrt feed; use the configured LuCI feed helpers.
include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
