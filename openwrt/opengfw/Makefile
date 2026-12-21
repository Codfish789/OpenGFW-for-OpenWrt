# SPDX-License-Identifier: LicenseRef-MITNC-1.0

include $(TOPDIR)/rules.mk

PKG_NAME:=opengfw
PKG_VERSION:=0.8.0
PKG_RELEASE:=1

PKG_LICENSE:=LicenseRef-MITNC-1.0
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Codfish789 <codfish@codfish.top>

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/Codfish789/OpenGFW-for-OpenWrt
GO_PKG_BUILD_PKG:=github.com/Codfish789/OpenGFW-for-OpenWrt/cmd/opengfwd
GO_PKG_LDFLAGS_X:=main.Version=$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/opengfw
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=OpenGFW-for-OpenWrt DPI & Multi-WAN Policy Firewall
  URL:=https://github.com/Codfish789/OpenGFW-for-OpenWrt
  DEPENDS:=$(GO_ARCH_DEPENDS) +ip-full +ca-bundle
  CONFLICTS:=
endef

define Package/opengfw/description
  OpenGFW-for-OpenWrt is an L3-L7 DPI, programmable traffic classification, and
  multi-WAN / side-router policy-based routing firewall (4-stage pipeline) for
  OpenWrt, iStoreOS, ImmortalWrt, and LEDE. Supports inline Linux NFQUEUE as well
  as automatic zero-kmod AF_PACKET + nftables fallback.
endef

define Package/opengfw/conffiles
/etc/config/opengfw
/etc/opengfw/custom-rules.yaml
/etc/opengfw/whitelist.txt
/etc/opengfw/blacklist.txt
/etc/opengfw/webhook.url
/etc/opengfw/webhook.secret
/etc/opengfw/ml_local_benign.list
endef

define Package/opengfw/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/opengfwd $(1)/usr/bin/opengfwd

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/opengfw.config $(1)/etc/config/opengfw
	chmod 0600 $(1)/etc/config/opengfw

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/opengfw.init $(1)/etc/init.d/opengfw

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/opengfw.hotplug $(1)/etc/hotplug.d/iface/99-opengfw

	$(INSTALL_DIR) $(1)/etc/hotplug.d/firewall
	$(INSTALL_DATA) ./files/opengfw.fw-hotplug $(1)/etc/hotplug.d/firewall/99-opengfw

	$(INSTALL_DIR) $(1)/usr/libexec/opengfw
	$(INSTALL_BIN) ./files/opengfw-fw.sh $(1)/usr/libexec/opengfw/fw-helper.sh

	$(INSTALL_DIR) $(1)/etc/opengfw
	$(INSTALL_CONF) ./files/custom-rules.yaml $(1)/etc/opengfw/custom-rules.yaml
	$(INSTALL_CONF) ./files/whitelist.txt $(1)/etc/opengfw/whitelist.txt
	$(INSTALL_CONF) ./files/blacklist.txt $(1)/etc/opengfw/blacklist.txt
endef

$(eval $(call GoBinPackage,opengfw))
$(eval $(call BuildPackage,opengfw))
