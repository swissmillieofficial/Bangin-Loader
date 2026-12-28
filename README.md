# Bangin'Loader

> Bangin'Loader ("Bangin' Sideloader" by Bangin Devs) is an untethered sideloader based on [SideStore](https://github.com/SideStore/SideStore).

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

Bangin'Loader is an iOS application that sideloads and refreshes apps on-device with a personal Apple ID. It keeps SideStore's bundle identifiers, App Groups, widget/extension targets, pairing, Anisette, and resigning flow intact.

This project is a fork of SideStore, which is itself a community-driven fork of [AltStore](https://github.com/rileytestut/AltStore). Upstream SideStore attribution and the AGPL-3.0 license remain in effect.

## Memory Increase

Settings includes a **Memory Increase** toggle (off by default). When enabled, Bangin'Loader requests and injects `com.apple.developer.kernel.increased-memory-limit` while signing sideloaded apps. The entitlement is applied only when the signing certificate/developer account and provisioning profile can grant it. Free Apple IDs that cannot grant the entitlement continue installing without it.

## Requirements
- Xcode 15+
- iOS 15+

## Building

Please see [CONTRIBUTING.md](./CONTRIBUTING.md). GitHub Actions can also produce an unsigned `BanginLoader.ipa` via the **BanginLoader unsigned IPA** workflow.

## Licensing

This project is licensed under the **AGPLv3 license**, matching upstream SideStore.
