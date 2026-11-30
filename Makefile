XCODEBUILD := /usr/bin/xcodebuild
PROJECT := DomainGuard.xcodeproj
SCHEME := DomainGuard
BUILD_DIR := $(CURDIR)/build
DEBUG_APP := $(BUILD_DIR)/Build/Products/Debug/DomainGuard.app
RELEASE_APP := $(BUILD_DIR)/Release/Build/Products/Release/DomainGuard.app
LOCAL_DESTINATION ?= platform=macOS
RELEASE_ARCHS ?= arm64 x86_64

export TEAM_ID APP_PROFILE FILTER_PROFILE DEVELOPER_ID_APPLICATION NOTARY_PROFILE

.DEFAULT_GOAL := help
.PHONY: help build check dmg release-build release-dmg clean clean-all

##
## Справка
##
help: ## Показать список команд
	@green= reset=; \
	if [ -t 1 ] && [ -z "$${NO_COLOR:-}" ]; then \
		green=$$(tput setaf 2 2>/dev/null) && reset=$$(tput sgr0 2>/dev/null) || { green=; reset=; }; \
	fi; \
	/usr/bin/awk -v green="$$green" -v reset="$$reset" '\
		/^##[[:blank:]]+[^[:blank:]]/ { \
			sub(/^##[[:blank:]]*/, ""); \
			if (groups++) print ""; \
			print $$0; \
			print ""; \
			next; \
		} \
		/^[^[:space:]#:]+::?[^#]*##([[:blank:]]|$$)/ { \
			target = substr($$0, 1, index($$0, ":") - 1); \
			description = substr($$0, index($$0, "##") + 2); \
			sub(/^[[:blank:]]*/, "", description); \
			printf "    make %s%-22s%s %s\n", green, target, reset, description; \
		}' $(MAKEFILE_LIST)

##
## Локальная сборка
##
build: ## Собрать приложение с подписью Apple Development
	$(XCODEBUILD) -project "$(PROJECT)" -scheme "$(SCHEME)" -configuration Debug \
		-destination "$(LOCAL_DESTINATION)" -derivedDataPath "$(BUILD_DIR)" build

check: ## Собрать приложение без подписи в build/Unsigned
	$(XCODEBUILD) -project "$(PROJECT)" -scheme "$(SCHEME)" -configuration Debug \
		-destination "$(LOCAL_DESTINATION)" -derivedDataPath "$(BUILD_DIR)/Unsigned" \
		CODE_SIGNING_ALLOWED=NO build

dmg: build ## Собрать приложение и упаковать локальный DMG
	DOMAIN_GUARD_REPLACE_LOCAL_DMG=1 ./distribution/package-dmg.sh --local "$(DEBUG_APP)"

##
## Релиз
##
release-build: ## Собрать приложение с подписью Developer ID
	@: "$${TEAM_ID:?Задайте TEAM_ID}" "$${DEVELOPER_ID_APPLICATION:?Задайте DEVELOPER_ID_APPLICATION}" \
		"$${APP_PROFILE:?Задайте APP_PROFILE}" "$${FILTER_PROFILE:?Задайте FILTER_PROFILE}"
	$(XCODEBUILD) -project "$(PROJECT)" -scheme "$(SCHEME)" -configuration Release \
		-destination 'generic/platform=macOS' -derivedDataPath "$(BUILD_DIR)/Release" \
		ARCHS="$(RELEASE_ARCHS)" ONLY_ACTIVE_ARCH=NO \
		CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$$DEVELOPER_ID_APPLICATION" \
		DEVELOPMENT_TEAM="$$TEAM_ID" ENABLE_HARDENED_RUNTIME=YES OTHER_CODE_SIGN_FLAGS=--timestamp \
		DOMAIN_GUARD_FILTER_ENTITLEMENT=content-filter-provider-systemextension \
		DOMAIN_GUARD_APP_PROFILE="$$APP_PROFILE" DOMAIN_GUARD_FILTER_PROFILE="$$FILTER_PROFILE" build

release-dmg: ## Собрать релиз, подписать и нотарифицировать DMG
	@: "$${NOTARY_PROFILE:?Задайте NOTARY_PROFILE}"
	$(MAKE) release-build
	./distribution/package-dmg.sh --release "$(RELEASE_APP)" "$$DEVELOPER_ID_APPLICATION" "$$NOTARY_PROFILE"

##
## Очистка
##
clean: ## Очистить продукты сборки Xcode, сохранив DMG
	@set -e; for variant in Debug Unsigned Release; do \
		directory="$(BUILD_DIR)/$$variant"; configuration="$$variant"; \
		case "$$variant" in \
			Debug) directory="$(BUILD_DIR)" ;; \
			Unsigned) configuration=Debug ;; \
		esac; \
		if [ -d "$$directory/Build" ]; then \
			$(XCODEBUILD) -project "$(PROJECT)" -scheme "$(SCHEME)" -configuration "$$configuration" \
				-destination 'generic/platform=macOS' -derivedDataPath "$$directory" clean; \
		fi; \
	done

clean-all: ## Удалить каталог build вместе с DMG
	@test -f DomainGuard.xcodeproj/project.pbxproj
	/bin/rm -rf -- ./build
