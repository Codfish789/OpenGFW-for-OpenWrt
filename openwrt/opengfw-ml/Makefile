include $(TOPDIR)/rules.mk

PKG_NAME:=opengfw-ml
PKG_VERSION:=2.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=OpenGFW-for-OpenWrt Contributors

PKG_SOURCE_DIR:=$(TOPDIR)/../../ml/sidecar

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/opengfw-ml
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=OpenGFW C++20 ML Encrypted Traffic Recognition Sidecar
  URL:=https://github.com/Codfish789/OpenGFW-for-OpenWrt
  DEPENDS:=@aarch64 +libstdcpp +libpthread
endef

define Package/opengfw-ml/description
  Decoupled C++20 machine-learning encrypted traffic recognition sidecar for OpenGFW.
  Designed for Qualcomm IPQ9570 (Quad Cortex-A73, 2 GB RAM, 8 GB ROM) and above.
  Runs pinned to CPU cores 2-3 with Fail-Open Unix Domain Socket IPC so opengfwd
  packet forwarding on cores 0-1 is never stalled.
endef

CMAKE_OPTIONS += \
	-DCMAKE_BUILD_TYPE=Release \
	-DUSE_ONNXRUNTIME=OFF \
	-DUSE_LIGHTGBM=OFF

define Package/opengfw-ml/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/opengfw-ml $(1)/usr/bin/opengfw-ml
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/opengfw-ml.init $(1)/etc/init.d/opengfw-ml
	$(INSTALL_DIR) $(1)/etc/opengfw/models
endef

$(eval $(call BuildPackage,opengfw-ml))
