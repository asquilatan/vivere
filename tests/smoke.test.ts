import { describe, expect, it } from "vitest";

import { CONFIG_PACKAGE_NAME } from "@vivere/config";
import { DNS_PACKAGE_NAME } from "@vivere/dns";
import {
  WORKER_PACKAGE_NAME,
  WORKER_WORKSPACE_LINKS,
} from "@vivere/worker";

describe("M0 workspace bootstrap", () => {
  it("exposes each workspace package under its scoped name", () => {
    expect(CONFIG_PACKAGE_NAME).toBe("@vivere/config");
    expect(DNS_PACKAGE_NAME).toBe("@vivere/dns");
    expect(WORKER_PACKAGE_NAME).toBe("@vivere/worker");
  });

  it("links worker to config and dns via workspace dependencies", () => {
    expect(WORKER_WORKSPACE_LINKS).toEqual([
      "@vivere/config",
      "@vivere/dns",
    ]);
  });
});
