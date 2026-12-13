// Same TLS and required SCRAM channel-binding checks as Demo Supermarket.
import { Client } from "pg";
import pgPackage from "pg/package.json" with { type: "json" };
const AuthenticationClient = Client;
export class RequiredChannelBindingClient extends AuthenticationClient {
  bindingState = "new";
  constructor(config) {
    if (pgPackage.version !== "8.22.0") throw new Error("provider_database_channel_binding_driver_unsupported");
    super({ ...config, enableChannelBinding: true });
    const ssl = this.ssl;
    if (!ssl || typeof ssl !== "object" || ssl.rejectUnauthorized !== true || typeof this.password !== "string" || !this.password) {
      throw new Error("provider_database_channel_binding_required");
    }
  }
  rejectBinding() {
    this._handleErrorEvent(new Error("provider_database_channel_binding_required"));
  }
  _handleErrorEvent(error) {
    if (this.bindingState === "failed") return;
    this.bindingState = "failed";
    this.connection.stream.destroy();
    super._handleErrorEvent(error);
  }
  _handleAuthCleartextPassword() {
    this.rejectBinding();
  }
  _handleAuthMD5Password() {
    this.rejectBinding();
  }
  _handleAuthSASL(message) {
    const stream = this.connection.stream;
    if (this.bindingState !== "new" || this._connectionError || !stream.encrypted || stream.authorized !== true || typeof stream.getPeerCertificate !== "function" || !stream.getPeerCertificate().raw?.length || !message.mechanisms.includes("SCRAM-SHA-256-PLUS")) {
      return this.rejectBinding();
    }
    this.bindingState = "initial";
    super._handleAuthSASL({ ...message, mechanisms: ["SCRAM-SHA-256-PLUS"] });
  }
  async _handleAuthSASLContinue(message) {
    if (this.bindingState !== "initial" || this.saslSession?.mechanism !== "SCRAM-SHA-256-PLUS" || this.saslSession.message !== "SASLInitialResponse") return this.rejectBinding();
    this.bindingState = "continuing";
    await super._handleAuthSASLContinue(message);
    if (!this._connectionError && this.saslSession?.message === "SASLResponse") this.bindingState = "response";
  }
  _handleAuthSASLFinal(message) {
    if (this.bindingState !== "response" || this.saslSession?.mechanism !== "SCRAM-SHA-256-PLUS" || this.saslSession.message !== "SASLResponse") return this.rejectBinding();
    super._handleAuthSASLFinal(message);
    if (!this._connectionError && this.saslSession === null) this.bindingState = "verified";
  }
  _handleReadyForQuery(message) {
    if (this._connectionError || this.bindingState === "failed") return;
    if (this.bindingState !== "verified") return this.rejectBinding();
    super._handleReadyForQuery(message);
  }
}
