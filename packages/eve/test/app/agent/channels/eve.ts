import { eveChannel } from "eve/channels/eve";
export default eveChannel({ auth: [((r: Request) => { const u = r.headers.get("x-user"); return u ? { attributes: {}, authenticator: "test", principalId: u, principalType: "user" } : null; }) as any] });
