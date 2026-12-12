#pragma once

#include <windows.h>

namespace kestrel::windows {

// True when the current process token is in the local Administrators group.
// Implemented directly so the minimal build does not depend on deprecated
// shell helpers.
inline bool is_admin() {
  SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
  PSID administrators = nullptr;
  if (::AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators) == 0) {
    return false;
  }
  BOOL member = FALSE;
  const BOOL ok = ::CheckTokenMembership(nullptr, administrators, &member);
  ::FreeSid(administrators);
  return ok != 0 && member != FALSE;
}

}  // namespace kestrel::windows
