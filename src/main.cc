#include "app/cli_dispatch.h"

int main(int argc, char** argv) {
  return kestrel::app::dispatch(argc, argv);
}
