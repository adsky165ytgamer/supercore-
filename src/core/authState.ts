export type TokenSource = 'google-auth' | 'manual' | 'none';

export interface AuthSessionState {
  uid: string | null;
  email: string | null;
  emailVerified: boolean;
  authProvider: string;
  googleIdToken: string | null;
  manualTokenOverride: string | null;
  tokenSource: TokenSource;
}

export function createInitialAuthState(): AuthSessionState {
  return {
    uid: null,
    email: null,
    emailVerified: false,
    authProvider: 'none',
    googleIdToken: null,
    manualTokenOverride: null,
    tokenSource: 'none',
  };
}

export function getActiveBearerToken(state: AuthSessionState): string {
  if (state.tokenSource === 'manual' && state.manualTokenOverride) {
    return state.manualTokenOverride;
  }
  if (state.tokenSource === 'google-auth' && state.googleIdToken) {
    return state.googleIdToken;
  }
  return state.manualTokenOverride ?? state.googleIdToken ?? '';
}

export function applyGoogleSignIn(
  state: AuthSessionState,
  user: { uid: string; email: string | null; emailVerified: boolean; idToken: string },
): AuthSessionState {
  // Respect an explicit manual override if already set, or default to google-auth when none/google-auth
  const nextSource: TokenSource =
    state.tokenSource === 'manual' && state.manualTokenOverride
      ? 'manual'
      : 'google-auth';

  return {
    uid: user.uid,
    email: user.email,
    emailVerified: user.emailVerified,
    authProvider: 'google.com',
    googleIdToken: user.idToken,
    manualTokenOverride: state.manualTokenOverride,
    tokenSource: nextSource,
  };
}

export function applyGoogleLogout(state: AuthSessionState): AuthSessionState {
  return {
    uid: null,
    email: null,
    emailVerified: false,
    authProvider: 'none',
    googleIdToken: null,
    manualTokenOverride: state.manualTokenOverride,
    tokenSource: state.manualTokenOverride ? 'manual' : 'none',
  };
}

export function applyManualToken(
  state: AuthSessionState,
  token: string | null,
): AuthSessionState {
  if (!token) {
    return {
      ...state,
      manualTokenOverride: null,
      tokenSource: state.googleIdToken ? 'google-auth' : 'none',
    };
  }
  return {
    ...state,
    manualTokenOverride: token,
    tokenSource: 'manual',
  };
}

export function revertToGoogleToken(state: AuthSessionState): AuthSessionState {
  return {
    ...state,
    manualTokenOverride: null,
    tokenSource: state.googleIdToken ? 'google-auth' : 'none',
  };
}
