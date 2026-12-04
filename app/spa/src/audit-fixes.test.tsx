// Regression tests for the December project audit fixes (PR #5 branch).
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const amplify = vi.hoisted(() => ({ configure: vi.fn(), signIn: vi.fn(), confirmSignIn: vi.fn(), fetchAuthSession: vi.fn(), signOut: vi.fn(), setKeyValueStorage: vi.fn() }));
vi.mock("aws-amplify", () => ({ Amplify: { configure: amplify.configure } }));
vi.mock("aws-amplify/auth", () => ({ signIn: amplify.signIn, confirmSignIn: amplify.confirmSignIn, fetchAuthSession: amplify.fetchAuthSession, signOut: amplify.signOut }));
vi.mock("aws-amplify/auth/cognito", () => ({ cognitoUserPoolsTokenProvider: { setKeyValueStorage: amplify.setKeyValueStorage } }));
vi.mock("aws-amplify/utils", () => ({ sessionStorage: { kind: "session" } }));

import { App } from "./App";
import { ApiError, messageFor } from "./api/client";
import type { AuthBackend } from "./auth/backend";
import { CognitoLogin } from "./auth/cognito";
import { Layout } from "./components/Layout";
import { DocumentPage } from "./portal/DocumentPage";
import { DocumentsPage } from "./portal/DocumentsPage";
import { EvidencePanel } from "./soc/EvidencePanel";
import { SocDashboard } from "./soc/SocDashboard";
import { evidence, incident, metrics } from "./test/fixtures";
import { fakeApi, meFor, renderWithSession } from "./test/render";

const DOC = { docId: "0192b3c4-0000-7000-8000-000000000001", title: "Plan", contentType: "text/plain", sizeBytes: 5, sha256: "a".repeat(64), classification: "internal", tags: [], ownerSub: "sub-admin", status: "AVAILABLE", createdAt: "t", updatedAt: "t", version: 2 } as const;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": status === 200 ? "application/json" : "application/problem+json" } });

describe("sign-in error state is not a dead end", () => {
  it("explains TENANT_INVALID and offers Retry and Sign out", async () => {
    expect(messageFor(new ApiError(403, "TENANT_INVALID", "x"))).toMatch(/not linked to a valid tenant/);
    expect(messageFor(new ApiError(500, "INTERNAL", "x"))).toMatch(/unexpected error/);
    const signOut = vi.fn(async () => undefined);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ code: "TENANT_INVALID" }, 403));
    render(<App backend={{ mode: "cognito", getIdToken: async () => "t", signOut, LoginForm: () => <p>login form</p> }} />);
    expect(await screen.findByText(/not linked to a valid tenant/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("login form")).toBeInTheDocument();
    expect(signOut).toHaveBeenCalled();
    fetchMock.mockRestore();
  });

  it("ends the local session even when global sign-out fails", async () => {
    let token: string | null = "tok";
    const backend: AuthBackend = {
      mode: "cognito",
      getIdToken: async () => token,
      signOut: vi.fn(async () => {
        token = null;
        throw new Error("network");
      }),
      LoginForm: () => <p>login form</p>,
    };
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => (String(input).endsWith("/api/me") ? json(meFor("member")) : json({ complete: true, accepted: [], pending: [] })));
    render(<App backend={backend} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("login form")).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});

describe("cognito new-password step", () => {
  it("never pre-fills the new password with the temporary one", async () => {
    amplify.signIn.mockResolvedValueOnce({ isSignedIn: false, nextStep: { signInStep: "CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED" } });
    render(<CognitoLogin onSignedIn={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Username or email"), { target: { value: "a" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "Temp-Password-1" } });
    fireEvent.submit(screen.getByRole("form", { name: "Sign in" }));
    const next = (await screen.findByLabelText("Choose a new password")) as HTMLInputElement;
    expect(next.value).toBe("");
  });
});

describe("permission-matched controls", () => {
  it("hides Delete without doc:delete, as the server route requires it", async () => {
    const me = { ...meFor("admin"), permissions: meFor("admin").permissions.filter((p) => p !== "doc:delete") };
    renderWithSession(<DocumentPage />, { api: fakeApi({ "GET /documents/": DOC }), me, path: `/documents/${DOC.docId}`, route: "/documents/:docId" });
    expect(await screen.findByRole("button", { name: "Save" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });

  it("links the platform audit for SecOps only", async () => {
    renderWithSession(<Layout>x</Layout>, { me: meFor("secops-analyst") });
    expect(screen.getByRole("link", { name: "Platform audit" })).toHaveAttribute("href", "/soc/audit");
    renderWithSession(<Layout>y</Layout>, { me: meFor("admin") });
    await waitFor(() => expect(screen.getAllByRole("link", { name: "Platform audit" })).toHaveLength(1));
  });
});

describe("SOC posture follows posture:read (merged with the redesign KPI tiles)", () => {
  const overview = { incidents: [incident()], metrics: metrics(), generatedAt: "t" };

  it("does not call /soc/posture without the permission and says why in the tiles", async () => {
    const me = { ...meFor("secops-analyst"), permissions: meFor("secops-analyst").permissions.filter((p) => p !== "posture:read") };
    const api = fakeApi({ "GET /soc/overview": overview });
    renderWithSession(<SocDashboard />, { api, me });
    const mode = await screen.findByRole("group", { name: "Containment mode" });
    expect(mode).toHaveTextContent("posture not permitted for this role");
    expect(api.calls.some(([, path]) => path.startsWith("/soc/posture"))).toBe(false);
    expect(screen.queryByText("Security posture is unavailable right now.")).toBeNull();
  });

  it("says so when the posture call fails", async () => {
    const api = fakeApi({ "GET /soc/overview": overview, "GET /soc/posture": () => Promise.reject(new ApiError(503, "SERVICE_UNAVAILABLE", "x")) });
    renderWithSession(<SocDashboard />, { api, me: meFor("secops-analyst") });
    expect(await screen.findByText("Security posture is unavailable right now.")).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Containment mode" })).toHaveTextContent("posture unavailable");
  });
});

describe("upload failure after the metadata step (merged with the redesign drop zone)", () => {
  it("reloads the list so the pending row is visible", async () => {
    let lists = 0;
    const api = fakeApi({
      "GET /documents": () => (lists++ === 0 ? { items: [] } : { items: [{ ...DOC, title: "Half done", status: "PENDING_UPLOAD" }] }),
      "POST /documents": { ...DOC, status: "PENDING_UPLOAD" },
      "PUT /documents/": () => Promise.reject(new ApiError(500, "INTERNAL", "x")),
    });
    renderWithSession(<DocumentsPage />, { api, me: meFor("member") });
    fireEvent.change(await screen.findByLabelText("File"), { target: { files: [new File(["x"], "x.txt", { type: "text/plain" })] } });
    fireEvent.submit(screen.getByRole("form", { name: "Upload a document" }));
    expect(await screen.findByText(/unexpected error/)).toBeInTheDocument();
    expect(await screen.findByText("Half done")).toBeInTheDocument();
    expect(lists).toBe(2);
  });
});

describe("evidence hash controls (merged with the redesign hash card)", () => {
  it("describes the buttons by the hash and swallows clipboard failures", async () => {
    // A plain function: vi.fn would attach its own handler to the returned promise (settledResults).
    const copied: string[] = [];
    const writeText = (text: string) => {
      copied.push(text);
      return Promise.reject(new Error("denied"));
    };
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const api = fakeApi({ "GET /soc/incidents/inc-1/evidence": evidence() });
    render(<EvidencePanel api={api} incidentId="inc-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Verify evidence" }));
    const [full] = await screen.findAllByRole("button", { name: "Full hash" });
    const code = document.getElementById(full!.getAttribute("aria-describedby")!)!;
    expect(code.tagName).toBe("CODE");
    expect(code).toHaveAttribute("title", `recorded SHA-256 ${"c".repeat(64)}`);
    expect(code).not.toHaveAttribute("aria-label");
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      fireEvent.click(screen.getAllByRole("button", { name: "Copy" })[0]!);
      await waitFor(() => expect(copied).toEqual(["c".repeat(64)]));
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      Reflect.deleteProperty(navigator, "clipboard");
    }
  });
});
