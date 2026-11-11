let sysmain_data = serviceInfo("sysmain");
if (sysmain_data && sysmain_data.pid) {
    let thread_detected = null;
    let run_time = 0;

    walk( "c:/windows/prefetch", ( file ) => {
        const check = lastWrite(file);
        if (check > run_time) {
            run_time = check;
            thread_detected = file;
        }
    });

    const now = time();
    if ( thread_detected ) {
        const difference = now - run_time;
        const limited_time = 15 * 60;

        if ( difference > limited_time ) {
            result(`7czxc6hafdztqcd7kf2z`, severe);
            log(`l. r. ${new Date(run_time * 1000).toLocaleString()}`)
        }
    }
}