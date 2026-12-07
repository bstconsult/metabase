;; all4y addition to Metabase (AGPL). Not part of upstream Metabase.
(ns metabase.sso.providers.keycloak
  "Keycloak OIDC authentication provider, one realm per host name. Derives from the base OIDC provider.

   A shared Metabase serves several tenants. Each tenant reaches it on its own host and has its own Keycloak realm
   ([[metabase.sso.settings/keycloak-realms]]). The realm is chosen from the request's Host header, and a user is
   bound to the realm of their first Keycloak login: the AuthIdentity `provider_id` is `<realm>:<sub>`, and a later
   login with the same email from another realm (or another subject) is refused."
  (:require
   [metabase.auth-identity.core :as auth-identity]
   [metabase.sso.db :as sso.db]
   [metabase.sso.settings :as sso-settings]
   [metabase.util.i18n :refer [tru]]
   [methodical.core :as methodical]))

(set! *warn-on-reflection* true)

(auth-identity/derive! :provider/keycloak :provider/oidc)

(def provider-name
  "Provider name stored on the AuthIdentity."
  "keycloak")

(defn request-host
  "Host name the request was sent to, as nginx passes it on."
  [request]
  (or (get-in request [:headers "host"])
      (:server-name request)))

(defn redirect-uri
  "Callback URI for a configured realm. Built from the configured host, never from the request. Always https,
  except for a realm entry with `\"url\"` set to an `http://localhost` address (local development)."
  [realm]
  (let [url (get realm "url")]
    (str (if (and (string? url) (re-matches #"http://localhost(:\d+)?" url))
           url
           (str "https://" (get realm "host")))
         "/auth/sso/keycloak/callback")))

(defn- oidc-config [realm]
  {:client-id     (get realm "client-id")
   :client-secret (get realm "client-secret")
   :issuer-uri    (get realm "issuer")
   :scopes        ["openid" "profile" "email"]
   :redirect-uri  (redirect-uri realm)})

(defn- realm-provider-id [realm sub]
  (str (get realm "realm") ":" sub))

(methodical/defmethod auth-identity/authenticate :provider/keycloak
  [_provider request]
  (let [realm (sso-settings/keycloak-realm-for-host (request-host request))]
    (cond
      (not (sso-settings/keycloak-enabled))
      {:success? false
       :error    :keycloak-not-enabled
       :message  (tru "Keycloak authentication is not enabled")}

      (not realm)
      {:success? false
       :error    :keycloak-unknown-host
       :message  (tru "Single sign-on is not configured for this address")}

      :else
      (let [auth-result (next-method _provider (assoc request :oidc-config (oidc-config realm)))]
        (if (and (true? (:success? auth-result))
                 (:user-data auth-result))
          (let [provider-id (realm-provider-id realm (:provider-id auth-result))]
            (-> auth-result
                (assoc :provider-id provider-id)
                (assoc-in [:user-data :provider-id] provider-id)
                (assoc-in [:user-data :sso_source] :keycloak)))
          auth-result)))))

(methodical/defmethod auth-identity/login! :provider/keycloak
  [provider {:keys [user user-data] :as request}]
  (let [bound (some-> user :id (sso.db/auth-identity-provider-id provider-name))]
    (cond
      ;; no account: only create one when provisioning is switched on
      (and (not user)
           (not (sso-settings/keycloak-user-provisioning-enabled)))
      (throw (ex-info (tru "Sorry, but you''ll need a Metabase account to view this page. Please contact your administrator.")
                      {:status-code 401}))

      ;; the account belongs to another realm or another Keycloak user with the same email
      (and bound (not= bound (:provider-id user-data)))
      (throw (ex-info (tru "This account is linked to a different single sign-on identity. Please contact your administrator.")
                      {:status-code 401}))

      :else
      (next-method provider request))))
