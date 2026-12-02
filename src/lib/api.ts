export type AuthUser = {
  id: string;
  email: string;
  username: string;
  display_name: string;
};

export type Profile = {
  id: string;
  handle: string;
  display_name: string;
  public_id: string;
};

export type Question = {
  id: string;
  target_profile_id?: string | null;
  asker_profile_id?: string | null;
  body: string;
  created_at: string;
  asker?: Pick<Profile, "handle" | "display_name"> | null;
  can_manage_question?: boolean;
  can_delete_question?: boolean;
  answer?: {
    body: string;
    created_at: string;
    updated_at: string;
  } | null;
};

export type AppNotification = {
  id: string;
  kind: "new_question" | "answer";
  question_id: string;
  question_body: string;
  answer_body: string | null;
  profile_display_name: string;
  profile_public_id: string;
  created_at: string;
  read_at: string | null;
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`/api${path}`, {
    ...options,
    headers,
    credentials: "same-origin",
  });
  if (response.status === 204) return undefined as T;

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError(response.status, "invalid_response", "The server returned an invalid response.");
  }
  if (!payload || typeof payload !== "object") {
    throw new ApiError(response.status, "invalid_response", "The server returned an invalid response.");
  }
  const data = payload as { error?: unknown; message?: unknown };

  if (!response.ok) {
    const code = typeof data.error === "string" ? data.error : "request_failed";
    const message = typeof data.message === "string" ? data.message : code;
    throw new ApiError(response.status, code, message);
  }
  return data as T;
}

export function openEventStream(path: string) {
  return new EventSource(`/api${path}`, { withCredentials: true });
}
