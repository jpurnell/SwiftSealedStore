# ``SwiftSealedStore``

Seal a value or a file at rest with AES-256-GCM, so every package in the portfolio encrypts local data the same reviewed way.

## Overview

This package is **pre-release**: the design is in `project/plans/proposals/SealedStore.md` and only the layout of a sealed blob exists in code. There is no public sealing API yet, so this catalogue has nothing to document beyond that. It is here so the documentation check examines something real, and it grows as the API does.

What the finished package will provide:

- A versioned header carrying an algorithm identifier and a key ID, so a key can be rotated without losing data.
- A key derived for every seal from a master key and a stored random salt.
- A typed context bound into each blob, so a blob sealed for one purpose cannot be opened as another.
- Opt-in readers for the older unversioned formats, used while a store migrates.

Where a key lives is the application's decision. This package never holds, stores or fetches one.
