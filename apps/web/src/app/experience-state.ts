export const demoCookie = "__Host-securefin-demo";
export const experienceCookie = "__Host-securefin-experience";
export type Experience = {
  mode: "normal" | "demo"; context_id: string; choose: boolean; real_name: string;
  person: { id: string; email: string; full_name: string; email_verified: boolean; role: "Customer" | "Support_Staff" | "System_Admin" };
  permissions: string[]; actors: { id: string; full_name: string; role: string; status: string }[];
};
