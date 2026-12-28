# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
PKG_NAME:=suricata-ips
PKG_VERSION:=0.2.3
PKG_RELEASE:=$(if $(CONFIG_SURICATA_IPS_EXTENDED),2,1)
PKG_CONFIG_DEPENDS:=CONFIG_SURICATA_IPS_EXTENDED
PKG_LICENSE:=GPL-2.0-only
PKGARCH:=all
include $(INCLUDE_DIR)/package.mk

define Package/suricata-ips
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Selected-rule Suricata IPS service
  DEPENDS:=+suricata +kmod-nft-queue +kmod-nfnetlink-queue +nftables-json +uci +jsonfilter +jshn +ucode +ucode-mod-fs +ucode-mod-digest +curl +ca-bundle +flock +coreutils-timeout +coreutils-stat +coreutils-sha256sum +coreutils-mv
endef

define Package/suricata-ips/description
 Optional supervised NFQUEUE service with a fixed ET Open policy,
 bounded memory-backed event logs, availability-first bypass, daily authenticated
 HTTPS updates and last-known-good rule recovery. Disabled until configured.
endef

define Package/suricata-ips/config
  config SURICATA_IPS_EXTENDED
    bool "Use the extended ET Open selection"
    depends on PACKAGE_suricata-ips
    default n
    help
      Include the larger rule selection for devices with sufficient memory.
      Both profiles leave protection disabled on a fresh installation.
endef

SURICATA_POLICY_DIR:=$(if $(CONFIG_SURICATA_IPS_EXTENDED),extended,policy)

define Package/suricata-ips/conffiles
/etc/config/suricata_ips
/usr/share/suricata-ips/selection.tsv
/usr/share/suricata-ips/categories.tsv
/usr/share/suricata-ips/source-notices.sha256
/usr/share/suricata-ips/reference.config
endef

define Build/Compile
endef

define Package/suricata-ips/install
	$(INSTALL_DIR) $(1)/usr/libexec/suricata-ips $(1)/usr/share/suricata-ips $(1)/etc/init.d $(1)/etc/config $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/render ./files/prepare ./files/engine ./files/guard ./files/activate ./files/status ./files/daily ./files/update $(1)/usr/libexec/suricata-ips/
	$(INSTALL_DATA) ./files/common ./files/select.awk $(1)/usr/libexec/suricata-ips/
	$(INSTALL_DIR) $(1)/usr/share/licenses/suricata-ips/et-open
	$(INSTALL_DATA) ./licenses/et-open/* $(1)/usr/share/licenses/suricata-ips/et-open/
	$(INSTALL_DATA) ./policy/reference.config ./policy/source-notices.sha256 $(1)/usr/share/suricata-ips/
	$(INSTALL_DATA) ./$(SURICATA_POLICY_DIR)/categories.tsv ./$(SURICATA_POLICY_DIR)/selection.tsv $(1)/usr/share/suricata-ips/
	$(INSTALL_BIN) ./files/init $(1)/etc/init.d/suricata-ips
	$(INSTALL_BIN) ./files/init-updates $(1)/etc/init.d/suricata-ips-updates
	$(INSTALL_CONF) ./files/config $(1)/etc/config/suricata_ips
	$(if $(CONFIG_SURICATA_IPS_EXTENDED),printf "\\t%s\\n" "option memory_profile 'extended'" "option mpm_algorithm 'ac-ks'" >> $(1)/etc/config/suricata_ips)
	$(INSTALL_DATA) ./files/sysupgrade $(1)/lib/upgrade/keep.d/suricata-ips
endef

$(eval $(call BuildPackage,suricata-ips))
