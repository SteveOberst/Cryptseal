#ifndef CRYPTSEAL_ABI_EXPORT_H
#define CRYPTSEAL_ABI_EXPORT_H

#if defined(_WIN32)
#  if defined(CRYPTSEAL_BUILD)
#    define CS_API __declspec(dllexport)
#  else
#    define CS_API __declspec(dllimport)
#  endif
#else
#  define CS_API __attribute__((visibility("default")))
#endif


#endif
