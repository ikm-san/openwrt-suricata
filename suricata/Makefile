# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=suricata
PKG_VERSION:=8.0.8
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://www.openinfosecfoundation.org/download/
PKG_HASH:=bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f

PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_CPE_ID:=cpe:/a:oisf:suricata
PKG_FIXUP:=autoreconf
PKG_INSTALL:=1
PKG_BUILD_PARALLEL:=1
PKG_CONFIG_DEPENDS:=CONFIG_SURICATA_NFQUEUE

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/rust-values.mk
PKG_BUILD_DEPENDS+=$(RUST_PKG_BUILD_DEPENDS)
PKG_CONFIG_DEPENDS+=$(RUST_PKG_CONFIG_DEPENDS)

define Package/suricata
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Suricata network intrusion detection
  URL:=https://suricata.io/
  DEPENDS:=$(RUST_PKG_DEPENDS) +libpcap +libpcre2 +libyaml +jansson +libcap-ng +zlib +libgcc +libpthread +librt +jsonfilter +coreutils-timeout +coreutils-sha256sum +coreutils-mv \
    +SURICATA_NFQUEUE:libnetfilter-queue +SURICATA_NFQUEUE:libnfnetlink +SURICATA_NFQUEUE:kmod-nft-queue
endef

define Package/suricata/description
 Suricata provides protocol-aware network intrusion detection and EVE JSON
 events. Passive inspection is the initial supported mode. Inline support is
 an optional experimental build setting and never enables blocking by default.
endef

define Package/suricata/config
  config SURICATA_NFQUEUE
    bool "Build experimental NFQUEUE support"
    depends on PACKAGE_suricata
    default y if PACKAGE_suricata-ips
    default n
endef

CONFIGURE_ARGS += \
--disable-python \
--disable-suricata-update \
--enable-af-packet \
--enable-unix-socket \
$(if $(CONFIG_SURICATA_NFQUEUE),--enable-nfqueue,--disable-nfqueue) \
--disable-nflog \
--disable-af-xdp \
--disable-dpdk \
--disable-ebpf \
--disable-ebpf-build \
--disable-hyperscan \
--disable-hwloc \
--disable-netmap \
--disable-pfring \
--disable-napatech \
--disable-dag \
--disable-geoip \
--disable-hiredis \
--disable-libmagic \
--disable-ndpi \
--disable-unittests \
--disable-gccmarch-native \
--disable-gccprotect \
--disable-gccprofile \
--disable-profiling \
--disable-debug \
--localstatedir=/var

CONFIGURE_VARS += \
$(CARGO_PKG_CONFIG_VARS) \
ac_cv_lib_unwind_unw_backtrace=no

MAKE_VARS += $(CARGO_PKG_CONFIG_VARS)
MAKE_FLAGS += CARGO_BUILD_ARGS="--frozen"

define Package/suricata/conffiles
/etc/config/suricata
/etc/suricata/suricata.yaml
/etc/suricata/rules/test.rules
/etc/suricata/threshold.config
endef

define Package/suricata/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/suricata $(1)/usr/bin/
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/suricata/rules $(1)/usr/libexec/suricata
	$(INSTALL_CONF) ./files/suricata.config $(1)/etc/config/suricata
	$(INSTALL_BIN) ./files/suricata.init $(1)/etc/init.d/suricata
	$(INSTALL_CONF) ./files/suricata.yaml $(1)/etc/suricata/suricata.yaml
	$(INSTALL_CONF) ./files/test.rules $(1)/etc/suricata/rules/test.rules
	$(INSTALL_BIN) ./files/render-config $(1)/usr/libexec/suricata/
	$(INSTALL_BIN) ./files/log-maintain $(1)/usr/libexec/suricata/
	$(INSTALL_BIN) ./files/launch $(1)/usr/libexec/suricata/
	$(INSTALL_BIN) ./files/ack $(1)/usr/libexec/suricata/
	$(INSTALL_DIR) $(1)/usr/share/suricata
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/etc/classification.config $(1)/etc/suricata/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/etc/reference.config $(1)/etc/suricata/
	$(INSTALL_CONF) ./files/threshold.config $(1)/etc/suricata/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/suricata/LICENSE
	$(INSTALL_DIR) $(1)/usr/share/licenses/suricata
	cd $(PKG_BUILD_DIR)/rust/vendor && find . -type f \( -iname '*license*' -o -iname '*copying*' -o -iname 'notice*' \) -exec cp --parents '{}' $(1)/usr/share/licenses/suricata/ \;
endef

$(eval $(call BuildPackage,suricata))
