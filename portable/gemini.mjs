import OpenAI from "openai";
import { GoogleAuth, IdentityPoolClient } from "google-auth-library";

export async function gemini({
  auth,
  key,
  required,
  identity,
  prompt,
  options,
}) {
  const value = (name) => required(key(name));
  const model =
    process.env[key("GEMINI_MODEL")] ||
    (auth === "gateway" ? "gemini-2.5-flash-lite" : "gemini-3.5-flash-lite");
  if (!/^[a-z0-9.-]+$/i.test(model)) throw new Error("Invalid Gemini model");
  if (auth === "gateway") {
    const token =
      process.env.VERCEL === "1"
        ? await identity()
        : required("VERCEL_OIDC_TOKEN");
    const gateway = new OpenAI({
      ...options,
      baseURL: "https://ai-gateway.vercel.sh/v1",
      apiKey: token,
      organization: null,
      project: null,
    });
    const response = await gateway.chat.completions.create({
      model: "google/" + model,
      messages: [{ role: "user", content: prompt }],
      response_format: { type: "json_object" },
    });
    const choice = response.choices[0];
    if (choice?.finish_reason !== "stop" || !choice.message.content)
      throw new Error("Incomplete Gemini response");
    return choice.message.content;
  }
  let url;
  const headers = { "Content-Type": "application/json" };
  if (auth === "api") {
    headers["x-goog-api-key"] = value("GEMINI_API_KEY");
    url =
      "https://generativelanguage.googleapis.com/v1beta/models/" +
      model +
      ":generateContent";
  } else {
    const scopes = ["https://www.googleapis.com/auth/cloud-platform"];
    const client =
      auth === "wif"
        ? new IdentityPoolClient({
            type: "external_account",
            audience: value("GEMINI_WIF_PROVIDER"),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
            token_url: "https://sts.googleapis.com/v1/token",
            subject_token_supplier: {
              getSubjectToken: () => identity(key("GEMINI_AUDIENCE")),
            },
            scopes,
          })
        : await new GoogleAuth({ scopes }).getClient();
    const { token } = await client.getAccessToken();
    if (!token) throw new Error("Google authentication incomplete");
    headers.Authorization = "Bearer " + token;
    url =
      "https://aiplatform.googleapis.com/v1/projects/" +
      encodeURIComponent(value("GEMINI_PROJECT")) +
      "/locations/global/publishers/google/models/" +
      model +
      ":generateContent";
  }
  const res = await options.fetch(url, {
    method: "POST",
    headers,
    redirect: "error",
    body: JSON.stringify({
      contents: [{ role: "user", parts: [{ text: prompt }] }],
      generationConfig: { responseMimeType: "application/json" },
    }),
  });
  if (!res.ok) {
    const { error } = (await res.json().catch(() => ({}))) ?? {};
    const quota =
      error?.status === "RESOURCE_EXHAUSTED" ||
      error?.details?.some?.((d) =>
        ["QUOTA_EXCEEDED", "BILLING_DISABLED", "RATE_LIMIT_EXCEEDED"].includes(
          d?.reason,
        ),
      ) ||
      /quota exceeded|insufficient credits|billing (?:is )?disabled/i.test(
        error?.message ?? "",
      );
    throw Object.assign(
      new Error(quota ? "insufficient_quota" : "Gemini failed"),
      { status: res.status },
    );
  }
  const candidate = (await res.json()).candidates?.[0];
  if (candidate?.finishReason !== "STOP")
    throw new Error("Incomplete Gemini response");
  return candidate.content.parts
    .filter((p) => !p.thought)
    .map((p) => p.text)
    .join("");
}
