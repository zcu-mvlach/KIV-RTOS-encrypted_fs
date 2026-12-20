#include "../../userspace/build/src_init_task.h"
#include "../../userspace/build/src_sos_task.h"
#include "../../userspace/build/src_oled_task.h"
#include "../../userspace/build/src_logger_task.h"
#include "../../userspace/build/src_counter_task.h"
#include "../../userspace/build/src_tilt_task.h"
#ifdef DEMO_SET_BCAST
#include "../../userspace/build/src_bcast_a_task.h"
#include "../../userspace/build/src_bcast_b_task.h"
#include "../../userspace/build/src_bcast_c_task.h"
#include "../../userspace/build/src_bcast_d_task.h"
#endif
#ifdef DEMO_SET_PIPE
#include "../../userspace/build/src_pipe_a_task.h"
#include "../../userspace/build/src_pipe_b_task.h"
#include "../../userspace/build/src_pipe_c_task.h"
#include "../../userspace/build/src_pipe_d_task.h"
#endif
#ifdef DEMO_SET_UART
#include "../../userspace/build/src_uart_task.h"
#endif

// az budeme umet cist SD kartu, tento soubor uplne zmizi
