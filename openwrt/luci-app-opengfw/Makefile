# SPDX-License-Identifier: LicenseRef-MITNC-1.0

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for OpenGFW-for-OpenWrt
LUCI_DEPENDS:=+luci-base +opengfw
LUCI_PKGARCH:=all

PKG_VERSION:=0.8.0
PKG_RELEASE:=1
PKG_LICENSE:=LicenseRef-MITNC-1.0
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Codfish789 <codfish@codfish.top>

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
