import chipwhisperer as cw
FIRMWARE = "bin/test.hex"
scope = cw.scope()
scope.default_setup()
cw.program_target(scope, cw.programmers.STM32FProgrammer, FIRMWARE)
print("Flash done.")
scope.dis()

