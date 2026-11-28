from django.conf import settings

OIDC_REQUEST_KEY = "_kik_oidc_authenticated"


def refresh(client, credential):
    refresh_token = credential.decrypted("refresh_token")
    if not refresh_token:
        raise ValueError("No usable OIDC refresh token.")
    metadata = client.load_server_metadata()
    with client._get_oauth_client(**metadata) as session:
        session.token = {"refresh_token": refresh_token}
        return session.refresh_token(
            client.access_token_url or metadata["token_endpoint"],
            refresh_token=refresh_token,
            timeout=settings.OIDC_HTTP_TIMEOUT,
        )
