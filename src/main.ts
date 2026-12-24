#!/usr/bin/env bun
// The entry of the published file (package.json, build). With cli.ts itself as the entry, bun 1.3 puts most modules
// into the bundle twice, and each copy has its own memory: what one part of Stet keeps, the other does not see.
import "./cli";
