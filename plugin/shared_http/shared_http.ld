SECTIONS
{
    . = 0x00000000;
    .text : {
        KEEP(*(.text.entry))
        KEEP(*(.text.data))
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.ARM.attributes)
        *(.note*)
        *(.eh_frame*)
        *(.data*)
        *(.bss*)
    }
}
