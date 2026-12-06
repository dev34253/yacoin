package=libX11
$(package)_version=1.8.14
$(package)_download_path=https://xorg.freedesktop.org/releases/individual/lib
$(package)_file_name=$(package)-$($(package)_version).tar.xz
$(package)_sha256_hash=bbc78c46217174655c2b32b138ad119f3ac15f50808b4d0b3a2677a4b1afc950
$(package)_dependencies=libxcb xtrans xorgproto

define $(package)_set_vars
$(package)_config_opts=--disable-xkb --disable-static
$(package)_config_opts+=--disable-specs --without-xmlto --without-fop --without-xsltproc
$(package)_config_opts_linux=--with-pic
endef

define $(package)_config_cmds
  $($(package)_autoconf)
endef

define $(package)_build_cmds
  $(MAKE)
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install
endef
