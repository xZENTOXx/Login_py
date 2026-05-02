import os
import json
from urllib import request as urllib_request
from urllib.error import HTTPError, URLError
from urllib.parse import quote

from flask import Flask, redirect, render_template, request, url_for, g
from auth0_server_python.auth_types import LogoutOptions
from auth import auth0
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('AUTH0_SECRET')

# Configure session for Auth0
app.config.update(
    SESSION_COOKIE_SECURE=False,  
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
)

@app.before_request
def store_request_response():
    """Make request/response available for Auth0 SDK"""
    g.store_options = {"request": request}

def _auth0_domain():
    """Return the Auth0 domain without protocol or trailing slash."""
    return os.getenv('AUTH0_DOMAIN', '').replace('https://', '').replace('http://', '').rstrip('/')

def _management_api_request(method, path, payload=None, token=None):
    """Call Auth0 Management API with a JSON request/response."""
    domain = _auth0_domain()
    url = f"https://{domain}{path}"
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    headers = {'Content-Type': 'application/json'}

    if token:
        headers['Authorization'] = f'Bearer {token}'

    req = urllib_request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib_request.urlopen(req, timeout=10) as response:
            body = response.read().decode('utf-8')
            return json.loads(body) if body else {}
    except HTTPError as error:
        details = error.read().decode('utf-8')
        raise RuntimeError(f"Auth0 API error {error.code}: {details}") from error
    except URLError as error:
        raise RuntimeError(f"No se pudo conectar con Auth0: {error.reason}") from error

def get_management_api_token():
    """Get a Management API access token using client credentials."""
    domain = _auth0_domain()
    payload = {
        'grant_type': 'client_credentials',
        'client_id': os.getenv('AUTH0_MANAGEMENT_CLIENT_ID', os.getenv('AUTH0_CLIENT_ID')),
        'client_secret': os.getenv('AUTH0_MANAGEMENT_CLIENT_SECRET', os.getenv('AUTH0_CLIENT_SECRET')),
        'audience': os.getenv('AUTH0_MANAGEMENT_AUDIENCE', f"https://{domain}/api/v2/"),
    }
    token_response = _management_api_request('POST', '/oauth/token', payload)
    return token_response['access_token']

def get_auth0_user_profile(user_id):
    """Fetch the current user profile directly from Auth0."""
    token = get_management_api_token()
    encoded_user_id = quote(user_id, safe='')
    return _management_api_request('GET', f"/api/v2/users/{encoded_user_id}", token=token)

def update_auth0_user_metadata(user_id, metadata):
    """Persist user_metadata in Auth0."""
    token = get_management_api_token()
    encoded_user_id = quote(user_id, safe='')
    return _management_api_request(
        'PATCH',
        f"/api/v2/users/{encoded_user_id}",
        {'user_metadata': metadata},
        token=token,
    )

def merge_user_profile(login_user, auth0_profile):
    """Keep template-friendly fields after reading from the Management API."""
    profile = login_user.copy()
    profile.update(auth0_profile or {})
    profile['sub'] = profile.get('sub') or profile.get('user_id') or login_user.get('sub')
    profile['name'] = profile.get('name') or login_user.get('name')
    profile['email'] = profile.get('email') or login_user.get('email')
    profile['picture'] = profile.get('picture') or login_user.get('picture')
    return profile

@app.route('/')
async def index():
    """Home page - shows login button or user profile"""
    user = await auth0.get_user(g.store_options)
    return render_template('index.html', user=user)

@app.route('/login')
async def login():
    """Redirect to Auth0 login"""
    authorization_url = await auth0.start_interactive_login({}, g.store_options)
    return redirect(authorization_url)

@app.route('/callback')
async def callback():
    """Handle Auth0 callback after login"""
    try:
        result = await auth0.complete_interactive_login(str(request.url), g.store_options)
        return redirect(url_for('index'))
    except Exception as e:
        return f"Authentication error: {str(e)}", 400

@app.route('/profile')
async def profile():
    """Protected route - shows user profile"""
    user = await auth0.get_user(g.store_options)
    
    if not user:
        return redirect(url_for('login'))
    
    message_type = None
    message = None
    profile_data = user

    try:
        profile_data = merge_user_profile(user, get_auth0_user_profile(user['sub']))
    except RuntimeError as error:
        message_type = 'error'
        message = str(error)

    user_metadata = profile_data.get('user_metadata') or {}

    return render_template(
        'profile.html',
        user=profile_data,
        user_metadata=user_metadata,
        message=message,
        message_type=message_type,
    )

@app.route('/actualizar-datos', methods=['POST'])
async def actualizar_datos():
    """Update the logged-in user's user_metadata in Auth0."""
    user = await auth0.get_user(g.store_options)

    if not user:
        return redirect(url_for('login'))

    metadata = {
        'tipo_documento': request.form.get('tipo_documento', '').strip(),
        'numero_documento': request.form.get('numero_documento', '').strip(),
        'direccion': request.form.get('direccion', '').strip(),
        'telefono': request.form.get('telefono', '').strip(),
    }

    try:
        profile_data = merge_user_profile(user, update_auth0_user_metadata(user['sub'], metadata))
        user_metadata = profile_data.get('user_metadata') or metadata
        return render_template(
            'profile.html',
            user=profile_data,
            user_metadata=user_metadata,
            message='Datos actualizados correctamente en Auth0.',
            message_type='success',
        )
    except RuntimeError as error:
        current_user = user.copy()
        current_user['user_metadata'] = metadata
        return render_template(
            'profile.html',
            user=current_user,
            user_metadata=metadata,
            message=str(error),
            message_type='error',
        ), 400

@app.route('/logout')
async def logout():
    """Logout and redirect to Auth0 logout"""
    options = LogoutOptions(return_to=url_for("index", _external=True))
    logout_url = await auth0.logout(options, g.store_options)
    return redirect(logout_url)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
