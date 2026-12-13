import { route } from "../../../src/routes.js";

// Keep the wallet's single requestId query separate from dynamic [action] routing.
export default { fetch: request => route(request) };
